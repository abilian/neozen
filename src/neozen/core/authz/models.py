"""Authorization domain models.

Defines the core models for role-based access control:
- Permission: A string representing an action on a resource
- Role: A named collection of permissions
- RoleAssignment: Links a subject to a role with optional scoping
- Scope: An organization, or a resource of the application's, a role applies in
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Final, Self


class ScopeType(StrEnum):
    """Scope types for role assignments."""

    GLOBAL = "global"  # Role applies everywhere
    RESOURCE = "resource"  # Role applies to a specific resource
    ORGANIZATION = "organization"  # Role applies within an organization


class Anonymous(Enum):
    """The type of `ANONYMOUS`."""

    VISITOR = "anonymous"


# Who asks when nobody is signed in. It holds no role; a policy may allow it
# ("anyone sees a public project"). No stored subject id can equal it.
ANONYMOUS: Final = Anonymous.VISITOR

# Whom a decision is about: a subject's id, or `ANONYMOUS`.
type Principal = str | Anonymous


@dataclass(frozen=True)
class Scope:
    """Where a role applies, when it isn't everywhere.

    Build one with `organization` or `resource`.

    Attributes:
        type: The kind of scope; not GLOBAL, since a global role applies in
            every scope already
        id: The organization's, or the resource's, as text
        resource_type: The kind of resource, as the application names it. A
            role on the project 42 isn't one on the document 42.
    """

    type: ScopeType
    id: str
    resource_type: str | None = None

    def __post_init__(self) -> None:
        if self.type == ScopeType.GLOBAL:
            msg = "Global roles apply in every scope: GLOBAL isn't one"
            raise ValueError(msg)
        if self.resource_type is not None and self.type != ScopeType.RESOURCE:
            msg = f"A scope of type {self.type} has no resource_type"
            raise ValueError(msg)
        _require_text(self.id)


def _require_text(scope_id: object) -> None:
    """Roles are stored with their ids as text. 42 would be another scope
    than "42" here, and the same one in some databases."""
    if not isinstance(scope_id, str):
        msg = f"A scope's id is text, not {type(scope_id).__name__}: str(id)"
        raise TypeError(msg)


def organization(organization_id: str) -> Scope:
    """The scope of an organization."""
    if not organization_id:
        msg = "An organization's scope needs its id"
        raise ValueError(msg)
    return Scope(ScopeType.ORGANIZATION, organization_id)


def resource(resource_type: str, resource_id: str) -> Scope:
    """The scope of one of the application's resources."""
    if not resource_type or not resource_id:
        msg = "A resource's scope needs its type and its id"
        raise ValueError(msg)
    return Scope(ScopeType.RESOURCE, resource_id, resource_type)


@dataclass(frozen=True)
class GrantedScopes:
    """Where a subject's roles give a permission (`RoleService.scopes_granting`).

    Attributes:
        everywhere: A global role gives it
        organizations: The ids of the organizations a role gives it in
        resources: The ids of the resources, of the type asked for
    """

    everywhere: bool = False
    organizations: frozenset[str] = frozenset()
    resources: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Permission:
    """A permission representing an action on a resource.

    Format: resource:action[:scope]

    Examples:
        - "user:read" - Read any user
        - "user:read:own" - Read only own profile
        - "post:delete:own" - Delete own posts only
        - "team:manage" - Full control over team settings
        - "*:*" - Superuser (all permissions)

    Attributes:
        resource: The resource type (e.g., "user", "post", "team", or "*")
        action: The action (e.g., "read", "write", "delete", or "*")
        scope: Optional scope qualifier (e.g., "own", "team", "all")
    """

    resource: str
    action: str
    scope: str | None = None

    # Regex pattern for permission strings
    _PATTERN: re.Pattern[str] = field(
        default=re.compile(r"^([a-z_*]+):([a-z_*]+)(?::([a-z_]+))?$"),
        repr=False,
        compare=False,
    )

    def __str__(self) -> str:
        """Return the string representation of the permission."""
        if self.scope:
            return f"{self.resource}:{self.action}:{self.scope}"
        return f"{self.resource}:{self.action}"

    @classmethod
    def parse(cls, permission_str: str) -> Self:
        """Parse a permission string into a Permission object.

        Args:
            permission_str: A permission string like "user:read:own"

        Returns:
            A Permission object

        Raises:
            ValueError: If the permission string is invalid
        """
        match = cls._PATTERN.match(permission_str.lower())
        if not match:
            msg = f"Invalid permission format: {permission_str}"
            raise ValueError(msg)

        resource, action, scope = match.groups()
        return cls(resource=resource, action=action, scope=scope)

    def matches(self, required: Permission) -> bool:
        """Check if this permission grants the required permission.

        Supports wildcard matching:
        - "*" matches any value in that position
        - A permission without scope matches any scope

        Args:
            required: The permission being checked

        Returns:
            True if this permission grants the required permission
        """
        # Check resource
        if self.resource != "*" and self.resource != required.resource:
            return False

        # Check action
        if self.action != "*" and self.action != required.action:
            return False

        # Check scope - if we have a scope, it must match
        # If we don't have a scope, we match any scope (more permissive)
        return not (self.scope is not None and self.scope != required.scope)


@dataclass(frozen=True)
class Role:
    """A named collection of permissions.

    Attributes:
        id: Unique identifier
        name: Role name (e.g., "admin", "editor", "viewer")
        description: Human-readable description
        permissions: Set of permissions granted by this role, those of the
            roles it includes too
        is_system: Whether this is a built-in role that cannot be deleted
        created_at: When the role was created
        includes: The names of the roles it includes, transitively: whoever
            holds it holds them, for `roles_required` too
    """

    id: str
    name: str
    permissions: frozenset[str]
    description: str = ""
    is_system: bool = False
    created_at: datetime | None = None
    includes: frozenset[str] = frozenset()

    @property
    def names(self) -> frozenset[str]:
        """Its name and those of the roles it includes."""
        return self.includes | {self.name}

    def has_permission(self, permission: str | Permission) -> bool:
        """Check if this role has a specific permission.

        Args:
            permission: The permission to check (string or Permission object)

        Returns:
            True if the role grants this permission
        """
        if isinstance(permission, str):
            required = Permission.parse(permission)
        else:
            required = permission

        for perm_str in self.permissions:
            perm = Permission.parse(perm_str)
            if perm.matches(required):
                return True
        return False


# Room for the names a role includes, comma-separated, in NeoZen's table.
INCLUDES_ROOM = 1024


@dataclass(frozen=True)
class Expanded:
    """What a role holds once its inclusions are followed."""

    permissions: frozenset[str]
    included: frozenset[str]


def expand_roles(
    declared: Mapping[str, tuple[Iterable[str], Iterable[str]]],
) -> dict[str, Expanded]:
    """For each role, by name, every permission it grants and every role it
    includes, transitively.

    Args:
        declared: For each role, its own permissions and the names of the
            roles it includes

    Raises:
        ValueError: A role that includes an unknown one, or itself through
            others
    """
    done: dict[str, Expanded] = {}

    def visit(name: str, path: tuple[str, ...]) -> Expanded:
        if name in path:
            msg = f"Roles that include one another: {' > '.join((*path, name))}"
            raise ValueError(msg)
        if name in done:
            return done[name]
        if name not in declared:
            msg = f"{path[-1]!r} includes {name!r}, which isn't a role"
            raise ValueError(msg)
        own, includes = declared[name]
        permissions: set[str] = set(own)
        included: set[str] = set()
        for other in includes:
            expanded = visit(other, (*path, name))
            permissions |= expanded.permissions
            included |= expanded.included | {other}
        done[name] = Expanded(frozenset(permissions), frozenset(included))
        return done[name]

    for name in declared:
        visit(name, ())
    return done


@dataclass(frozen=True)
class HeldRole:
    """A role someone holds, where and until when: their own, or that of one
    of their active groups (`group_id`).

    The input of `decide`: NeoZen's storage gives them, and an application
    that keeps roles in its own tables builds them.
    """

    role: Role
    scope_type: ScopeType = ScopeType.GLOBAL
    scope_id: str | None = None
    resource_type: str | None = None
    expires_at: datetime | None = None
    group_id: str | None = None

    @property
    def role_id(self) -> str:
        return self.role.id

    @property
    def scope(self) -> Scope | None:
        """Where it applies; None for everywhere."""
        if self.scope_type == ScopeType.GLOBAL or self.scope_id is None:
            return None
        return Scope(self.scope_type, self.scope_id, self.resource_type)


@dataclass(frozen=True)
class RoleAssignment:
    """Links a subject to a role with optional scoping.

    Attributes:
        id: Unique identifier
        subject_id: The subject receiving the role
        role_id: The role being assigned
        scope_type: How the role is scoped (global, organization, resource)
        scope_id: ID of the organization or resource (if scoped)
        granted_by: Subject who granted the role (None for system)
        granted_at: When the role was granted
        expires_at: When the assignment expires (None for permanent)
        resource_type: The kind of resource (if scoped to one)
    """

    id: str
    subject_id: str
    role_id: str
    scope_type: ScopeType = ScopeType.GLOBAL
    scope_id: str | None = None
    granted_by: str | None = None
    granted_at: datetime | None = None
    expires_at: datetime | None = None
    resource_type: str | None = None

    def is_expired(self) -> bool:
        """Check if this assignment has expired."""
        if self.expires_at is None:
            return False
        return datetime.now(tz=self.expires_at.tzinfo) > self.expires_at

    def is_valid(self) -> bool:
        """Check if this assignment is currently valid (not expired)."""
        return not self.is_expired()


def first_not_held(
    wanted: Iterable[Permission], held: Collection[Permission]
) -> Permission | None:
    """The first permission that none of the held ones gives: nobody grants
    more than they hold."""
    for permission in wanted:
        if not any(mine.matches(permission) for mine in held):
            return permission
    return None


# What puts someone in charge of a group, given on its scope (`group_scope`):
# they choose its members, who hold its roles.
MANAGE_GROUP = "group:manage"
GROUP_RESOURCE = "group"


def group_scope(group_id: str) -> Scope:
    """The scope of one group, as a resource."""
    return resource(GROUP_RESOURCE, group_id)


# Who owns an organization. Only `OrganizationService` gives and takes it.
OWNER_ROLE = "organization:owner"

# Built-in role definitions
BUILTIN_ROLES = {
    OWNER_ROLE: Role(
        id=f"builtin:{OWNER_ROLE}",
        name=OWNER_ROLE,
        description="Owner of an organization",
        permissions=frozenset(["organization:*", "member:*", "access:*"]),
        is_system=True,
    ),
    "superuser": Role(
        id="builtin:superuser",
        name="superuser",
        description="Full system access",
        permissions=frozenset(["*:*"]),
        is_system=True,
    ),
    "admin": Role(
        id="builtin:admin",
        name="admin",
        description="Administrative access",
        permissions=frozenset(["user:*", "role:*", "client:*"]),
        is_system=True,
    ),
    "user": Role(
        id="builtin:user",
        name="user",
        description="Basic authenticated user",
        permissions=frozenset(["user:read:own", "user:update:own"]),
        is_system=True,
    ),
}


# What a group can't hold, wherever it is given: power over the installation,
# or over an organization. Whoever keeps the group, a directory say, would
# otherwise appoint administrators.
GROUPS_CANT_HOLD = frozenset({"superuser", "admin", OWNER_ROLE})
_EVERYTHING = Permission.parse("*:*")


def group_may_hold(
    name: str,
    permissions: Iterable[str],
    withheld: Collection[str] = (),
    included: Collection[str] = (),
) -> bool:
    """Whether a group may hold the role of that name and permissions.

    Not one of `GROUPS_CANT_HOLD`, nor one granting ``*:*`` (which a role can
    gain after it was given), nor one of `withheld`: the console's
    `require_role`, which can change after it was given. Nor one including
    any of them (`included`, transitively).
    """
    names = {name, *included}
    return (
        names.isdisjoint(GROUPS_CANT_HOLD)
        and names.isdisjoint(withheld)
        and not any(Permission.parse(p).matches(_EVERYTHING) for p in permissions)
    )
