"""Authorization services.

Provides business logic for role management and authorization checking.
"""

from __future__ import annotations

import re
import typing
from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import UTC, datetime

from neozen.core.authz.decision import (
    Decision,
    TokenGrant,
    decide,
    granting,
)
from neozen.core.authz.exceptions import (
    GroupRoleError,
    PermissionDenied,
    RoleAlreadyExists,
    RoleAssignmentNotFound,
    RoleIncluded,
    RoleNotFound,
    SystemRoleError,
)
from neozen.core.authz.models import (
    BUILTIN_ROLES,
    INCLUDES_ROOM,
    OWNER_ROLE,
    Anonymous,
    GrantedScopes,
    HeldRole,
    Permission,
    Principal,
    Role,
    Scope,
    ScopeType,
    expand_roles,
    group_may_hold,
)
from neozen.core.authz.policy import Policy, PolicyChain
from neozen.core.crypto import generate_token
from neozen.core.repository import DoesNotExist, RepositoryProtocol
from neozen.core.utils import ensure_utc

# What a role name may be.
ROLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


class RoleModelProtocol(typing.Protocol):
    """Protocol for role storage models."""

    @property
    def id(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def description(self) -> str: ...

    # Comma-separated permission strings
    @property
    def permissions(self) -> str: ...

    @property
    def is_system(self) -> bool: ...

    @property
    def created_at(self) -> datetime: ...

    def get_permissions_list(self) -> list[str]:
        """Return permissions as a list."""
        ...


@typing.runtime_checkable
class LockingRoleRepository(typing.Protocol):
    """A role repository that makes changes to roles wait for one another,
    until the transaction ends. NeoZen's SQL one does; without it, two
    changes at once can each miss the other's, until the next change of
    either."""

    async def lock_all(self) -> None: ...


@typing.runtime_checkable
class IncludingRoleModel(typing.Protocol):
    """A role model that keeps the roles a role includes. NeoZen's SQL one
    does; with another, roles include nothing.

    `permissions` then holds everything the role grants, the included
    roles' too, as `RoleService` keeps them.
    """

    @property
    def includes(self) -> str:
        """The names of the roles it includes, comma-separated."""
        ...

    @property
    def included(self) -> str:
        """All of them, transitively."""
        ...

    @property
    def own_permissions(self) -> str | None:
        """Its own permissions; None while it includes nothing."""
        ...


def _names(text: str) -> list[str]:
    return [n.strip() for n in text.split(",") if n.strip()]


def included_names(role: object) -> frozenset[str]:
    """The roles a stored role includes, transitively."""
    if isinstance(role, IncludingRoleModel):
        return frozenset(_names(role.included))
    return frozenset()


def _asked_scopes(
    scopes: Collection[Scope] | None,
    scope_type: ScopeType | None,
    scope_id: str | None,
) -> list[Scope]:
    """The scopes a check names, given as a list or as one type and id."""
    if scopes is not None:
        if scope_type is not None or scope_id is not None:
            msg = "Give scopes, or a scope_type and scope_id, not both"
            raise ValueError(msg)
        return list(scopes)
    _require_scope_id(scope_type, scope_id)
    if scope_type is not None and scope_type != ScopeType.GLOBAL and scope_id:
        return [Scope(scope_type, scope_id)]
    return []


def own_permissions(role: RoleModelProtocol) -> list[str]:
    """A stored role's own permissions, without those it includes."""
    return _declared(role)[0]


def _declared(role: RoleModelProtocol) -> tuple[list[str], list[str]]:
    """A stored role's own permissions and the roles it names."""
    if isinstance(role, IncludingRoleModel) and role.own_permissions is not None:
        return _names(role.own_permissions), _names(role.includes)
    return role.get_permissions_list(), []


class HeldRoleProtocol(typing.Protocol):
    """A role held somewhere until some time: a subject's, or a group's."""

    @property
    def role_id(self) -> str: ...

    @property
    def scope_type(self) -> ScopeType: ...

    @property
    def scope_id(self) -> str | None: ...

    @property
    def expires_at(self) -> datetime | None: ...


class GroupRoleAssignmentProtocol(HeldRoleProtocol, typing.Protocol):
    """A role given to a group, which its members hold."""

    @property
    def group_id(self) -> str: ...


class RoleAssignmentModelProtocol(HeldRoleProtocol, typing.Protocol):
    """Protocol for role assignment storage models."""

    @property
    def id(self) -> str: ...

    @property
    def subject_id(self) -> str: ...

    @property
    def granted_by(self) -> str | None: ...

    @property
    def granted_at(self) -> datetime: ...


@typing.runtime_checkable
class ScopedAssignmentLookup[A: RoleAssignmentModelProtocol](typing.Protocol):
    """A role assignment repository that finds several scopes' in one query.

    NeoZen's SQL repository is one. For another, there is a lookup per scope.
    """

    async def get_in_scopes(
        self, subject_id: str, scopes: Collection[Scope]
    ) -> list[A]:
        """The subject's global assignments, and those in any of the scopes."""
        ...


@typing.runtime_checkable
class HeldRoleLookup(typing.Protocol):
    """A role assignment repository that finds what a subject holds in one
    query: its own roles and its active groups', with the roles themselves.

    NeoZen's SQL repository is one. For another, groups give no roles.
    """

    async def get_held(
        self, subject_id: str, scopes: Collection[Scope] | None = None
    ) -> list[HeldRole]:
        """All the subject holds; with `scopes`, what is global or in one."""
        ...


def _require_scope_id(scope_type: ScopeType | None, scope_id: str | None) -> None:
    """A scope without its id would mean every organization's, or resource's."""
    if scope_type not in {None, ScopeType.GLOBAL} and scope_id is None:
        msg = f"A {scope_type} scope needs a scope_id"
        raise ValueError(msg)


class _Place(typing.NamedTuple):
    """Where an assignment is: a scope, or everywhere."""

    scope_type: ScopeType
    scope_id: str | None
    resource_type: str | None


def _place(scope: Scope | None, scope_type: ScopeType, scope_id: str | None) -> _Place:
    if scope is None:
        _require_scope_id(scope_type, scope_id)
        return _Place(scope_type, scope_id, None)
    if scope_type != ScopeType.GLOBAL or scope_id is not None:
        msg = "Give a scope, or a scope_type and scope_id, not both"
        raise ValueError(msg)
    return _Place(scope.type, scope.id, scope.resource_type)


def _resource_type(assignment: HeldRoleProtocol) -> str | None:
    """None on a model from before resources had types, which has no column."""
    return getattr(assignment, "resource_type", None)


def assignment_scope(assignment: HeldRoleProtocol) -> Scope | None:
    """Where an assignment is; None for everywhere."""
    if assignment.scope_type == ScopeType.GLOBAL or assignment.scope_id is None:
        return None
    return Scope(assignment.scope_type, assignment.scope_id, _resource_type(assignment))


def in_force[A: HeldRoleProtocol](assignments: Iterable[A]) -> list[A]:
    """The assignments that haven't expired."""
    now = datetime.now(UTC)
    return [
        a for a in assignments if a.expires_at is None or ensure_utc(a.expires_at) > now
    ]


class RoleService[R: RoleModelProtocol, A: RoleAssignmentModelProtocol]:
    """Service for managing roles.

    Provides CRUD operations for roles and role assignments. The roles a
    subject holds are its own and those of its active groups, if the
    assignment repository finds them (`HeldRoleLookup`), but for those a
    group can't hold (`group_may_hold`).
    """

    def __init__(
        self,
        role_repository: RepositoryProtocol[R],
        role_assignment_repository: RepositoryProtocol[A],
        *,
        id_generator: typing.Callable[[], str] | None = None,
        group_role_repository: RepositoryProtocol[typing.Any] | None = None,
        withheld_from_groups: Collection[str] = (),
    ) -> None:
        """Initialize the role service.

        Args:
            role_repository: Repository for role storage
            role_assignment_repository: Repository for role assignments
            id_generator: Function to generate unique IDs (defaults to token generator)
            group_role_repository: Where the roles given to groups are written;
                None for a storage without them
            withheld_from_groups: Roles that don't count through a group, besides
                NeoZen's own: the console's `require_role`
        """
        self.role_repository = role_repository
        self.role_assignment_repository = role_assignment_repository
        self._id_generator = id_generator or (lambda: generate_token(prefix="role_"))
        self.group_role_repository = group_role_repository
        self.withheld_from_groups = frozenset(withheld_from_groups)

    # -------------------------------------------------------------------------
    # Role CRUD
    # -------------------------------------------------------------------------

    async def create_role(
        self,
        name: str,
        permissions: list[str],
        *,
        description: str = "",
        includes: Collection[str] = (),
    ) -> R:
        """Create a new role.

        Args:
            name: Unique role name
            permissions: List of permission strings
            description: Human-readable description
            includes: The roles it includes, whose permissions it holds

        Returns:
            The created role

        Raises:
            RoleAlreadyExists: If a role with this name already exists
            ValueError: A name other than letters, digits and ``_.:-``, a
                malformed permission, or an unknown role to include.
            TypeError: `includes` with a role model that can't keep them
        """
        # It goes into URLs and forms as it is (the admin console's).
        if not ROLE_NAME.fullmatch(name):
            msg = (
                f"Invalid role name {name!r}: up to 64 letters, digits and "
                "_ . : -, starting with a letter or digit"
            )
            raise ValueError(msg)
        await self._lock()
        # Check for existing role
        if name == OWNER_ROLE or await self.role_repository.exists(name=name):
            raise RoleAlreadyExists(name)

        # Validate permissions format
        for perm in permissions:
            Permission.parse(perm)  # Raises ValueError if invalid
        if includes:
            await self._check_includes(name, list(permissions), list(includes))

        role = await self.role_repository.create(
            id=self._id_generator(),
            name=name,
            description=description,
            permissions=",".join(permissions),
            is_system=False,
        )
        if includes:
            await self._expand({name: (list(permissions), list(includes))})
            return await self.get_role(name)
        return role

    async def get_role(self, name: str) -> R:
        """Get a role by name.

        Args:
            name: The role name

        Returns:
            The role

        Raises:
            RoleNotFound: If the role does not exist
        """
        try:
            return await self.role_repository.get_one_by(name=name)
        except DoesNotExist as e:
            raise RoleNotFound(name) from e

    async def get_role_by_id(self, role_id: str) -> R:
        """Get a role by ID.

        Args:
            role_id: The role ID

        Returns:
            The role

        Raises:
            RoleNotFound: If the role does not exist
        """
        try:
            return await self.role_repository.get_one_by(id=role_id)
        except DoesNotExist as e:
            raise RoleNotFound(role_id) from e

    async def list_roles(self) -> list[R]:
        """List all roles.

        Returns:
            List of all roles
        """
        return await self.role_repository.get_many_by()

    async def update_role(
        self,
        name: str,
        *,
        permissions: list[str] | None = None,
        description: str | None = None,
        includes: Collection[str] | None = None,
    ) -> R:
        """Update a role, and the roles that include it.

        Args:
            name: The role name
            permissions: New permissions of its own (optional)
            description: New description (optional)
            includes: The roles it includes, replacing those it did

        Returns:
            The updated role

        Raises:
            RoleNotFound: If the role does not exist
            SystemRoleError: If trying to modify a system role
            ValueError: A malformed permission, or an unknown role to
                include, or one that includes this one
            TypeError: `includes` with a role model that can't keep them
        """
        await self._lock()
        role = await self.get_role(name)

        if role.is_system:
            raise SystemRoleError(name, "update")

        if description is not None:
            role = await self.role_repository.update_obj(role, description=description)
        if permissions is None and includes is None:
            return role
        for perm in permissions or ():
            Permission.parse(perm)
        own, named = _declared(role)
        own = own if permissions is None else list(permissions)
        named = named if includes is None else list(includes)
        if named:
            await self._check_includes(name, own, named)
        await self._expand({name: (own, named)})
        return await self.get_role(name)

    async def _check_includes(
        self, name: str, permissions: list[str], includes: list[str]
    ) -> None:
        """Refuse what the stored roles can't include, before writing.

        Raises:
            TypeError: A role model that keeps no included roles
            ValueError: `organization:owner`, an unknown role, a cycle, or
                more names than the column holds
        """
        if not hasattr(self.role_repository.model_type, "includes"):
            msg = "This role model keeps no included roles (IncludingRoleModel)"
            raise TypeError(msg)
        if OWNER_ROLE in includes:
            msg = f"{OWNER_ROLE} is given by OrganizationService only"
            raise ValueError(msg)
        stored = await self.role_repository.get_many_by()
        declared = {r.name: _declared(r) for r in stored}
        declared[name] = (permissions, includes)
        expanded = expand_roles(declared)
        if len(",".join(sorted(expanded[name].included))) > INCLUDES_ROOM:
            msg = f"{name!r} includes too many roles to store"
            raise ValueError(msg)

    async def _lock(self) -> None:
        """One change to roles at a time: each reads every role, to store
        what the roles that include it hold."""
        if isinstance(self.role_repository, LockingRoleRepository):
            await self.role_repository.lock_all()

    async def _expand(self, changed: Mapping[str, tuple[list[str], list[str]]]) -> None:
        """Store the `changed` roles' own permissions and included roles,
        and what every role then holds: theirs, and their includers'.

        Raises:
            ValueError: An unknown role to include, or a cycle; nothing is
                written then
        """
        stored = {r.name: r for r in await self.role_repository.get_many_by()}
        declared = {n: _declared(r) for n, r in stored.items()} | dict(changed)
        expanded = expand_roles(declared)
        for name, role in stored.items():
            own, named = declared[name]
            # Its own first, in their order: a role that includes nothing
            # is written as it was given.
            granted = [*own, *sorted(expanded[name].permissions - set(own))]
            values: dict[str, str | None] = {"permissions": ",".join(granted)}
            if isinstance(role, IncludingRoleModel):
                values |= {
                    "included": ",".join(sorted(expanded[name].included)),
                    "includes": ",".join(named),
                    "own_permissions": ",".join(own) if named else None,
                }
            if any(getattr(role, k) != v for k, v in values.items()):
                await self.role_repository.update_obj(role, **values)

    async def delete_role(self, name: str) -> None:
        """Delete a role.

        Args:
            name: The role name

        Raises:
            RoleNotFound: If the role does not exist
            SystemRoleError: If trying to delete a system role
            RoleIncluded: Another role includes it
        """
        await self._lock()
        role = await self.get_role(name)

        if role.is_system:
            raise SystemRoleError(name, "delete")
        includers = sorted(
            r.name
            for r in await self.role_repository.get_many_by()
            if name in _declared(r)[1]
        )
        if includers:
            raise RoleIncluded(name, includers)

        await self.role_repository.delete(role)

    # -------------------------------------------------------------------------
    # Role Assignment
    # -------------------------------------------------------------------------

    async def assign_role(
        self,
        subject_id: str,
        role_name: str,
        *,
        scope: Scope | None = None,
        scope_type: ScopeType = ScopeType.GLOBAL,
        scope_id: str | None = None,
        granted_by: str | None = None,
        expires_at: datetime | None = None,
    ) -> A:
        """Assign a role to a subject.

        A subject holds a role once per scope: assigning it again renews
        the assignment with the new grant's terms.

        Args:
            subject_id: The subject receiving the role
            role_name: The role to assign
            scope: The organization or resource it applies in; everywhere
                without one
            scope_type: How the role is scoped, instead of `scope`
            scope_id: ID of the organization or resource, required if scoped
            granted_by: Who granted the role
            expires_at: When the assignment expires

        Returns:
            The role assignment

        Raises:
            RoleNotFound: If the role does not exist
            SystemRoleError: A system role in an organization, or an
                organization's owner, which `OrganizationService` makes
            ValueError: A scope without its scope_id, a
                scope_id without its scope_type, or both a scope and a
                scope_type
        """
        place = _place(scope, scope_type, scope_id)
        if place.scope_type == ScopeType.GLOBAL and place.scope_id is not None:
            # `revoke_role` takes one: it may be stored from before this check.
            msg = "A scope_id needs its scope_type: a global role applies everywhere"
            raise ValueError(msg)
        if role_name == OWNER_ROLE:
            raise SystemRoleError(role_name, "assign")
        role = await self.get_role(role_name)
        if role.is_system and place.scope_type == ScopeType.ORGANIZATION:
            raise SystemRoleError(role_name, "assign in an organization the")
        held = await self._assignments(subject_id, role.id, place)
        grant = {
            "granted_by": granted_by,
            "granted_at": datetime.now(UTC),
            # SQLite stores no time zone.
            "expires_at": None if expires_at is None else ensure_utc(expires_at),
        }
        if held:  # one assignment per role and scope: a new grant renews it
            return await self.role_assignment_repository.update_obj(held[0], **grant)
        return await self.role_assignment_repository.create(
            id=self._id_generator(),
            subject_id=subject_id,
            role_id=role.id,
            scope_type=place.scope_type,
            scope_id=place.scope_id,
            **({"resource_type": place.resource_type} if place.resource_type else {}),
            **grant,
        )

    async def revoke_role(
        self,
        subject_id: str,
        role_name: str,
        *,
        scope: Scope | None = None,
        scope_type: ScopeType = ScopeType.GLOBAL,
        scope_id: str | None = None,
    ) -> None:
        """Revoke a role from a subject.

        Args:
            subject_id: The subject losing the role
            role_name: The role to revoke
            scope: The organization or resource it was assigned in
            scope_type: The scope of the assignment, instead of `scope`
            scope_id: The scope ID, required if scoped

        Raises:
            RoleNotFound: If the role does not exist
            RoleAssignmentNotFound: If the assignment does not exist
            SystemRoleError: An organization's owner
            ValueError: A scope without its scope_id, or
                both a scope and a scope_type
        """
        place = _place(scope, scope_type, scope_id)
        if role_name == OWNER_ROLE:
            raise SystemRoleError(role_name, "revoke")
        role = await self.get_role(role_name)
        held = await self._assignments(subject_id, role.id, place)
        if not held:
            raise RoleAssignmentNotFound(subject_id, role_name)
        for assignment in held:  # a storage without the index could have copies
            await self.role_assignment_repository.delete(assignment)

    async def assign_role_to_group(
        self,
        group_id: str,
        role_name: str,
        *,
        scope: Scope | None = None,
        granted_by: str | None = None,
        expires_at: datetime | None = None,
    ) -> GroupRoleAssignmentProtocol:
        """Give a role to a group: its active members hold it.

        It checks no permission, as `assign_role` doesn't:
        `OrganizationService.grant_to_group` does. A group holds a role once
        per scope: giving it again renews it.

        Args:
            group_id: The group
            role_name: The role
            scope: The organization or resource it applies in; everywhere
                without one
            granted_by: Who gives it
            expires_at: When it ends

        Raises:
            GroupRoleError: A role a group can't hold (`group_may_hold`).
            RoleNotFound: There is no such role.
            SystemRoleError: A system role in an organization.
        """
        groups = self._group_role_writes()
        place = _place(scope, ScopeType.GLOBAL, None)
        role = await self.get_role(role_name)
        if not group_may_hold(
            role.name,
            role.get_permissions_list(),
            self.withheld_from_groups,
            included_names(role),
        ):
            raise GroupRoleError(role_name)
        if role.is_system and place.scope_type == ScopeType.ORGANIZATION:
            raise SystemRoleError(role_name, "assign in an organization the")
        grant = {
            "granted_by": granted_by,
            "granted_at": datetime.now(UTC),
            "expires_at": None if expires_at is None else ensure_utc(expires_at),
        }
        if held := await self._group_assignments(group_id, role.id, place):
            return await groups.update_obj(held[0], **grant)
        return await groups.create(
            id=self._id_generator(),
            group_id=group_id,
            role_id=role.id,
            scope_type=place.scope_type,
            scope_id=place.scope_id,
            resource_type=place.resource_type,
            **grant,
        )

    async def revoke_role_from_group(
        self, group_id: str, role_name: str, *, scope: Scope | None = None
    ) -> None:
        """Take a role from a group, in exactly that scope.

        Raises:
            RoleAssignmentNotFound: The group doesn't hold it there.
            RoleNotFound: There is no such role.
        """
        groups = self._group_role_writes()
        role = await self.get_role(role_name)
        place = _place(scope, ScopeType.GLOBAL, None)
        held = await self._group_assignments(group_id, role.id, place)
        if not held:
            raise RoleAssignmentNotFound(group_id, role_name, holder="group")
        for assignment in held:
            await groups.delete(assignment)

    def _group_role_writes(self) -> RepositoryProtocol[typing.Any]:
        if self.group_role_repository is None:
            msg = "This RoleService has no group_role_repository"
            raise TypeError(msg)
        return self.group_role_repository

    async def _group_assignments(
        self, group_id: str, role_id: str, place: _Place
    ) -> list[typing.Any]:
        """The group's assignments of the role in exactly this scope."""
        found = await self._group_role_writes().get_many_by(
            group_id=group_id,
            role_id=role_id,
            scope_type=place.scope_type,
            scope_id=place.scope_id,
        )
        return [a for a in found if _resource_type(a) == place.resource_type]

    async def _assignments(
        self, subject_id: str, role_id: str, place: _Place
    ) -> list[A]:
        """The subject's assignments of the role in exactly this scope."""
        found = await self.role_assignment_repository.get_many_by(
            subject_id=subject_id,
            role_id=role_id,
            scope_type=place.scope_type,
            scope_id=place.scope_id,
        )
        return [a for a in found if _resource_type(a) == place.resource_type]

    async def roles_applying(
        self, subject_id: str, scopes: Collection[Scope], *, lasting: bool = False
    ) -> list[Role]:
        """The subject's global roles, and those in any of the scopes.

        Args:
            subject_id: The subject
            scopes: The scopes
            lasting: Leave out those held until a date, and those held through
                a group, which end when the subject leaves it
        """
        return [
            h.role
            for h in await self.held_applying(subject_id, scopes, lasting=lasting)
        ]

    async def held_applying(
        self, subject_id: str, scopes: Collection[Scope], *, lasting: bool = False
    ) -> list[HeldRole]:
        """As `roles_applying`, with where each is held and through which
        group: what `decide` reads."""
        held = in_force(await self._held(subject_id, frozenset(scopes)))
        if lasting:
            held = [h for h in held if h.expires_at is None and h.group_id is None]
        return held

    async def _in_scopes(self, subject_id: str, scopes: Collection[Scope]) -> list[A]:
        repository = self.role_assignment_repository
        if isinstance(repository, ScopedAssignmentLookup):
            return await repository.get_in_scopes(subject_id, scopes)
        found = await repository.get_many_by(
            subject_id=subject_id, scope_type=ScopeType.GLOBAL
        )
        for scope in scopes:
            found += [
                a
                for a in await repository.get_many_by(
                    subject_id=subject_id, scope_type=scope.type, scope_id=scope.id
                )
                if _resource_type(a) == scope.resource_type
            ]
        return found

    async def scopes_granting(
        self, subject_id: str, permission: str, *, resource_type: str | None = None
    ) -> GrantedScopes:
        """Where the subject's roles give a permission, to list what it may reach.

        The application turns it into a filter of its own query: everything,
        or what belongs to one of the organizations, or is one of the
        resources. Policies aren't applied, as they look at one resource at a
        time: an application whose policies deny still checks each row.

        Args:
            subject_id: The subject
            permission: The permission required
            resource_type: The kind of resource listed
        """
        held = await self.held_roles(subject_id)
        return granting(held, permission, resource_type)

    async def held_roles(self, subject_id: str) -> list[HeldRole]:
        """Every role the subject holds and that is in force, wherever it
        applies: what `granting` and a list's filter (`permitted`) read."""
        return in_force(await self._held(subject_id))

    async def get_subject_roles(
        self,
        subject_id: str,
        *,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        include_expired: bool = False,
    ) -> list[Role]:
        """Get all roles assigned to a subject, or to its active groups.

        Args:
            subject_id: The subject ID
            scope_type: Filter by scope type (optional). Alone, it lists the
                roles of that type in every scope: a listing, which checks
                nothing; `has_permission` needs the scope id.
            scope_id: Filter by scope ID (optional). Of a resource, the roles
                assigned without a resource type; `roles_applying` takes one.
            include_expired: Include expired assignments

        Returns:
            List of roles assigned to the subject
        """
        # Global ones only, the commonest question, in the query.
        held = await self._held(
            subject_id, () if scope_type == ScopeType.GLOBAL else None
        )
        held = [
            h
            for h in held
            if (scope_type is None or h.scope_type == scope_type)
            and (scope_id is None or h.scope_id == scope_id)
        ]
        if scope_type == ScopeType.RESOURCE and scope_id is not None:
            # A role on the document 42 isn't one on any other 42.
            held = [h for h in held if h.resource_type is None]
        return [h.role for h in (held if include_expired else in_force(held))]

    async def _held(
        self, subject_id: str, scopes: Collection[Scope] | None = None
    ) -> list[HeldRole]:
        """What the subject holds, but for what a group can't hold: all of
        it, or what is global or in one of the scopes."""
        repository = self.role_assignment_repository
        if isinstance(repository, HeldRoleLookup):
            return [
                h
                for h in await repository.get_held(subject_id, scopes)
                if h.group_id is None
                or group_may_hold(
                    h.role.name,
                    h.role.permissions,
                    self.withheld_from_groups,
                    h.role.includes,
                )
            ]
        if scopes is None:
            found = await repository.get_many_by(subject_id=subject_id)
        else:
            found = await self._in_scopes(subject_id, scopes)
        roles = await self._role_table() if found else {}
        return [
            HeldRole(
                roles[a.role_id],
                a.scope_type,
                a.scope_id,
                _resource_type(a),
                a.expires_at,
            )
            for a in found
            if a.role_id in roles  # not a deleted role's
        ]

    async def _role_table(self) -> dict[str, Role]:
        """Every role, by id: one query, whatever the number of assignments."""
        # ponytail: loads every role; filter by id when the repository
        # protocol grows an "in" lookup, if role tables get large.
        return {
            r.id: Role(
                id=r.id,
                name=r.name,
                permissions=frozenset(r.get_permissions_list()),
                description=r.description,
                is_system=r.is_system,
                created_at=r.created_at,
                includes=included_names(r),
            )
            for r in await self.role_repository.get_many_by()
        }

    async def get_subject_role_assignments(
        self,
        subject_id: str,
    ) -> list[A]:
        """Get all role assignments for a subject: its own, not its groups'.

        Args:
            subject_id: The subject ID

        Returns:
            List of role assignments
        """
        return await self.role_assignment_repository.get_many_by(subject_id=subject_id)

    async def get_group_role_assignments(self, subject_id: str) -> list[HeldRole]:
        """The roles the subject holds through its active groups, expired or
        not, but for those a group can't hold."""
        return [h for h in await self._held(subject_id) if h.group_id is not None]

    # -------------------------------------------------------------------------
    # Built-in Role Management
    # -------------------------------------------------------------------------

    async def ensure_builtin_roles(
        self, *, owner_permissions: Collection[str] = ()
    ) -> None:
        """Ensure all built-in roles exist in the database.

        Args:
            owner_permissions: What the application adds to the permissions of
                an organization's owner. The role gets what it misses, of
                NeoZen's and the application's, and loses nothing: a console
                or a command that calls this without them takes none away.

        Raises:
            ValueError: A malformed permission.
            SystemRoleError: A role of the application's has the owner's name.
        """
        for permission in owner_permissions:
            Permission.parse(permission)
        for name, role in BUILTIN_ROLES.items():
            if not await self.role_repository.exists(name=name):
                await self.role_repository.create(
                    id=role.id,
                    name=role.name,
                    description=role.description,
                    permissions=",".join(role.permissions),
                    is_system=True,
                )
        owner = await self.get_role(OWNER_ROLE)
        if not owner.is_system:
            raise SystemRoleError(OWNER_ROLE, "take the name of the")
        held = owner.get_permissions_list()
        wanted = {*BUILTIN_ROLES[OWNER_ROLE].permissions, *owner_permissions}
        if missing := wanted.difference(held):
            await self.role_repository.update_obj(
                owner, permissions=",".join([*held, *sorted(missing)])
            )


# The scopes a resource is in, from its row (`AuthorizationService.scopes_of`).
type ScopesOf = Callable[[typing.Any], Iterable[Scope]]


class AuthorizationService:
    """Service for checking authorization.

    Provides methods to check if a subject has permission to perform
    an action, using roles and policies.
    """

    def __init__(
        self,
        role_service: RoleService[typing.Any, typing.Any],
        *,
        policies: list[Policy] | None = None,
        default_deny: bool = True,
        scopes_of: Mapping[type, ScopesOf] | None = None,
    ) -> None:
        """Initialize the authorization service.

        Args:
            role_service: Service for role management
            policies: List of policies to evaluate (optional)
            default_deny: Deny if no permission or policy matches
            scopes_of: For a class of resources, the scopes one of them is
                in, read from its row: its own, its parent's, its
                organization's. A check given such a resource and no scopes
                counts the roles in them, so a role on a project applies to
                its issues. Pure: it reads attributes, it queries nothing.

        Example:
            AuthorizationService(roles, scopes_of={
                Issue: lambda issue: [
                    resource("issue", str(issue.id)),
                    resource("project", str(issue.project_id)),
                    organization(str(issue.organization_id)),
                ],
            })
        """
        self.role_service = role_service
        self.scopes_of = dict(scopes_of or {})
        self.policy_chain = PolicyChain(
            policies=policies or [],
            default_deny=default_deny,
        )

    def add_policy(self, policy: Policy) -> None:
        """Add a policy to the chain."""
        self.policy_chain.add_policy(policy)

    async def has_permission(
        self,
        subject_id: Principal,
        permission: str,
        *,
        resource: typing.Any | None = None,
        scopes: Collection[Scope] | None = None,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        context: dict[str, typing.Any] | None = None,
        token: TokenGrant | None = None,
    ) -> bool:
        """Check if a subject has a specific permission.

        Args:
            subject_id: The subject attempting the action, or `ANONYMOUS`,
                who holds no role
            permission: The permission required (e.g., "user:read")
            resource: The resource being accessed (optional)
            scopes: The scopes the action happens in: the resource's, and its
                organization's. Roles in any of them count, and global ones.
                Without one, only global roles count: `admin` of one
                organization isn't admin everywhere. **The organization comes
                from the resource's row, never from the request**: a member of
                one organization could otherwise name another's resource.
                Without `scopes` or `scope_type`, those `scopes_of` gives the
                resource, if its class has some.
            scope_type: One scope, instead of `scopes`.
            scope_id: The scope's ID, required with any scope but global.
            context: Additional context for policy evaluation
            token: The API token the request came with: the permission must
                be one of its scopes, and a bound token reaches nothing
                outside the scope it is bound to

        Returns:
            True if the subject has the permission

        Raises:
            ValueError: If a non-global scope comes without its ID, or
                `scopes` with a scope_type.

        Example:
            allowed = await authorization.has_permission(
                subject_id,
                "project:read",
                scopes=[
                    resource("project", str(project.id)),
                    organization(project.organization_id),
                ],
            )
        """
        decision = await self.decide(
            subject_id,
            permission,
            resource=resource,
            scopes=scopes,
            scope_type=scope_type,
            scope_id=scope_id,
            context=context,
            token=token,
        )
        return decision.allowed

    async def decide(
        self,
        subject_id: Principal,
        permission: str,
        *,
        resource: typing.Any | None = None,
        scopes: Collection[Scope] | None = None,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        context: dict[str, typing.Any] | None = None,
        token: TokenGrant | None = None,
    ) -> Decision:
        """As `has_permission`, with the reasons: the roles that grant it,
        the policies that allowed or denied, the token, or the default."""
        if scopes is None and scope_type is None and resource is not None:
            scopes = self._scopes_of(resource)
        asked = _asked_scopes(scopes, scope_type, scope_id)
        held = (
            []
            if isinstance(subject_id, Anonymous)
            else await self.role_service.held_applying(subject_id, asked)
        )
        return decide(
            held,
            self.policy_chain.policies,
            subject_id,
            permission,
            resource,
            context,
            default_deny=self.policy_chain.default_deny,
            token=token,
            scopes=asked,
        )

    def _scopes_of(self, resource: object) -> list[Scope] | None:
        """The scopes `scopes_of` gives the resource, by its class or the
        nearest base; None if none is declared."""
        for cls in type(resource).__mro__:
            if (scopes_of := self.scopes_of.get(cls)) is not None:
                return list(scopes_of(resource))
        return None

    async def require_permission(
        self,
        subject_id: Principal,
        permission: str,
        *,
        resource: typing.Any | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        scopes: Collection[Scope] | None = None,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        context: dict[str, typing.Any] | None = None,
        token: TokenGrant | None = None,
    ) -> None:
        """Require that a subject has a specific permission.

        Args:
            subject_id: The subject attempting the action
            permission: The permission required
            resource: The resource being accessed (optional)
            resource_type: Type of resource for error message (optional)
            resource_id: ID of resource for error message (optional)
            scopes: The scopes the action happens in, as for `has_permission`
            scope_type: One scope, instead of `scopes`
            scope_id: The scope's ID, required with any scope but global
            context: Additional context for policy evaluation
            token: The API token the request came with, as for
                `has_permission`

        Raises:
            PermissionDenied: If the subject lacks the permission; its
                `decision` says why
        """
        decision = await self.decide(
            subject_id,
            permission,
            resource=resource,
            scopes=scopes,
            scope_type=scope_type,
            scope_id=scope_id,
            context=context,
            token=token,
        )
        if not decision.allowed:
            raise PermissionDenied(
                permission=permission,
                subject_id=subject_id if isinstance(subject_id, str) else None,
                resource_type=resource_type,
                resource_id=resource_id,
                decision=decision,
            )

    async def can(
        self,
        subject_id: Principal,
        permission: str,
        resource: typing.Any | None = None,
    ) -> bool:
        """Shorthand for has_permission.

        Args:
            subject_id: The subject attempting the action
            permission: The permission required
            resource: The resource being accessed (optional)

        Returns:
            True if the subject has the permission
        """
        return await self.has_permission(subject_id, permission, resource=resource)

    async def require(
        self,
        subject_id: Principal,
        permission: str,
        resource: typing.Any | None = None,
    ) -> None:
        """Shorthand for require_permission.

        Args:
            subject_id: The subject attempting the action
            permission: The permission required
            resource: The resource being accessed (optional)

        Raises:
            PermissionDenied: If the subject lacks the permission
        """
        await self.require_permission(subject_id, permission, resource=resource)
