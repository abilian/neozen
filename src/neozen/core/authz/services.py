"""Authorization services.

Provides business logic for role management and authorization checking.
"""

from __future__ import annotations

import typing
from datetime import UTC, datetime

from neozen.core.authz.exceptions import (
    PermissionDenied,
    RoleAlreadyExists,
    RoleAssignmentNotFound,
    RoleNotFound,
    SystemRoleError,
)
from neozen.core.authz.models import (
    BUILTIN_ROLES,
    Permission,
    Role,
    ScopeType,
)
from neozen.core.authz.policy import Policy, PolicyChain, PolicyResult, RolePolicy
from neozen.core.crypto import generate_token
from neozen.core.repository import DoesNotExist, RepositoryProtocol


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


class RoleAssignmentModelProtocol(typing.Protocol):
    """Protocol for role assignment storage models."""

    @property
    def id(self) -> str: ...

    @property
    def subject_id(self) -> str: ...

    @property
    def role_id(self) -> str: ...

    @property
    def scope_type(self) -> ScopeType: ...

    @property
    def scope_id(self) -> str | None: ...

    @property
    def granted_by(self) -> str | None: ...

    @property
    def granted_at(self) -> datetime: ...

    @property
    def expires_at(self) -> datetime | None: ...


def _require_scope_id(scope_type: ScopeType | None, scope_id: str | None) -> None:
    """A team or resource scope without its id would mean every team's."""
    if scope_type not in {None, ScopeType.GLOBAL} and scope_id is None:
        msg = f"A {scope_type} scope needs a scope_id"
        raise ValueError(msg)


class RoleService[R: RoleModelProtocol, A: RoleAssignmentModelProtocol]:
    """Service for managing roles.

    Provides CRUD operations for roles and role assignments.
    """

    def __init__(
        self,
        role_repository: RepositoryProtocol[R],
        role_assignment_repository: RepositoryProtocol[A],
        *,
        id_generator: typing.Callable[[], str] | None = None,
    ) -> None:
        """Initialize the role service.

        Args:
            role_repository: Repository for role storage
            role_assignment_repository: Repository for role assignments
            id_generator: Function to generate unique IDs (defaults to token generator)
        """
        self.role_repository = role_repository
        self.role_assignment_repository = role_assignment_repository
        self._id_generator = id_generator or (lambda: generate_token(prefix="role_"))

    # -------------------------------------------------------------------------
    # Role CRUD
    # -------------------------------------------------------------------------

    async def create_role(
        self,
        name: str,
        permissions: list[str],
        *,
        description: str = "",
    ) -> R:
        """Create a new role.

        Args:
            name: Unique role name
            permissions: List of permission strings
            description: Human-readable description

        Returns:
            The created role

        Raises:
            RoleAlreadyExists: If a role with this name already exists
        """
        # Check for existing role
        if await self.role_repository.exists(name=name):
            raise RoleAlreadyExists(name)

        # Validate permissions format
        for perm in permissions:
            Permission.parse(perm)  # Raises ValueError if invalid

        role = await self.role_repository.create(
            id=self._id_generator(),
            name=name,
            description=description,
            permissions=",".join(permissions),
            is_system=False,
        )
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
    ) -> R:
        """Update a role.

        Args:
            name: The role name
            permissions: New permissions (optional)
            description: New description (optional)

        Returns:
            The updated role

        Raises:
            RoleNotFound: If the role does not exist
            SystemRoleError: If trying to modify a system role
        """
        role = await self.get_role(name)

        if role.is_system:
            raise SystemRoleError(name, "update")

        updates: dict[str, typing.Any] = {}
        if permissions is not None:
            # Validate permissions format
            for perm in permissions:
                Permission.parse(perm)
            updates["permissions"] = ",".join(permissions)
        if description is not None:
            updates["description"] = description

        if updates:
            return await self.role_repository.update_obj(role, **updates)
        return role

    async def delete_role(self, name: str) -> None:
        """Delete a role.

        Args:
            name: The role name

        Raises:
            RoleNotFound: If the role does not exist
            SystemRoleError: If trying to delete a system role
        """
        role = await self.get_role(name)

        if role.is_system:
            raise SystemRoleError(name, "delete")

        await self.role_repository.delete(role)

    # -------------------------------------------------------------------------
    # Role Assignment
    # -------------------------------------------------------------------------

    async def assign_role(
        self,
        subject_id: str,
        role_name: str,
        *,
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
            scope_type: How the role is scoped
            scope_id: ID of the team or resource, required if scoped
            granted_by: Who granted the role
            expires_at: When the assignment expires

        Returns:
            The role assignment

        Raises:
            RoleNotFound: If the role does not exist
            ValueError: A team or resource scope without its scope_id
        """
        role = await self.get_role(role_name)
        held = await self._assignments(subject_id, role.id, scope_type, scope_id)
        grant = {
            "granted_by": granted_by,
            "granted_at": datetime.now(UTC),
            "expires_at": expires_at,
        }
        if held:  # one assignment per role and scope: a new grant renews it
            return await self.role_assignment_repository.update_obj(held[0], **grant)
        return await self.role_assignment_repository.create(
            id=self._id_generator(),
            subject_id=subject_id,
            role_id=role.id,
            scope_type=scope_type,
            scope_id=scope_id,
            **grant,
        )

    async def revoke_role(
        self,
        subject_id: str,
        role_name: str,
        *,
        scope_type: ScopeType = ScopeType.GLOBAL,
        scope_id: str | None = None,
    ) -> None:
        """Revoke a role from a subject.

        Args:
            subject_id: The subject losing the role
            role_name: The role to revoke
            scope_type: The scope of the assignment
            scope_id: The scope ID, required if scoped

        Raises:
            RoleNotFound: If the role does not exist
            RoleAssignmentNotFound: If the assignment does not exist
            ValueError: A team or resource scope without its scope_id
        """
        role = await self.get_role(role_name)
        held = await self._assignments(subject_id, role.id, scope_type, scope_id)
        if not held:
            raise RoleAssignmentNotFound(subject_id, role_name)
        for assignment in held:  # an older NeoZen could store copies
            await self.role_assignment_repository.delete(assignment)

    async def _assignments(
        self,
        subject_id: str,
        role_id: str,
        scope_type: ScopeType,
        scope_id: str | None,
    ) -> list[A]:
        """The subject's assignments of the role in exactly this scope."""
        _require_scope_id(scope_type, scope_id)
        return await self.role_assignment_repository.get_many_by(
            subject_id=subject_id,
            role_id=role_id,
            scope_type=scope_type,
            scope_id=scope_id,
        )

    async def get_subject_roles(
        self,
        subject_id: str,
        *,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        include_expired: bool = False,
    ) -> list[Role]:
        """Get all roles assigned to a subject.

        Args:
            subject_id: The subject ID
            scope_type: Filter by scope type (optional). Alone, it lists the
                roles of that type in every scope: a listing, which checks
                nothing; `has_permission` needs the scope id.
            scope_id: Filter by scope ID (optional)
            include_expired: Include expired assignments

        Returns:
            List of roles assigned to the subject
        """
        filters: dict[str, typing.Any] = {"subject_id": subject_id}
        if scope_type is not None:
            filters["scope_type"] = scope_type
        if scope_id is not None:
            filters["scope_id"] = scope_id

        assignments = await self.role_assignment_repository.get_many_by(**filters)

        # Filter out expired assignments
        now = datetime.now(UTC)
        valid_assignments = []
        for a in assignments:
            if include_expired or a.expires_at is None:
                valid_assignments.append(a)
            else:
                # Handle both timezone-aware and naive datetimes
                expires_at = a.expires_at
                if expires_at.tzinfo is None:
                    # Naive datetime - assume UTC
                    expires_at = expires_at.replace(tzinfo=UTC)
                if expires_at > now:
                    valid_assignments.append(a)

        if not valid_assignments:
            return []

        # One query for the roles, whatever the number of assignments.
        # ponytail: loads every role; filter by id when the repository
        # protocol grows an "in" lookup, if role tables get large.
        role_models = {r.id: r for r in await self.role_repository.get_many_by()}
        roles: list[Role] = []
        for assignment in valid_assignments:
            role_model = role_models.get(assignment.role_id)
            if role_model is None:  # deleted role, dangling assignment
                continue
            roles.append(
                Role(
                    id=role_model.id,
                    name=role_model.name,
                    permissions=frozenset(role_model.get_permissions_list()),
                    description=role_model.description,
                    is_system=role_model.is_system,
                    created_at=role_model.created_at,
                )
            )

        return roles

    async def get_subject_role_assignments(
        self,
        subject_id: str,
    ) -> list[A]:
        """Get all role assignments for a subject.

        Args:
            subject_id: The subject ID

        Returns:
            List of role assignments
        """
        return await self.role_assignment_repository.get_many_by(subject_id=subject_id)

    # -------------------------------------------------------------------------
    # Built-in Role Management
    # -------------------------------------------------------------------------

    async def ensure_builtin_roles(self) -> None:
        """Ensure all built-in roles exist in the database."""
        for name, role in BUILTIN_ROLES.items():
            if not await self.role_repository.exists(name=name):
                await self.role_repository.create(
                    id=role.id,
                    name=role.name,
                    description=role.description,
                    permissions=",".join(role.permissions),
                    is_system=True,
                )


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
    ) -> None:
        """Initialize the authorization service.

        Args:
            role_service: Service for role management
            policies: List of policies to evaluate (optional)
            default_deny: Deny if no permission or policy matches
        """
        self.role_service = role_service
        self.policy_chain = PolicyChain(
            policies=policies or [],
            default_deny=default_deny,
        )

    def add_policy(self, policy: Policy) -> None:
        """Add a policy to the chain."""
        self.policy_chain.add_policy(policy)

    async def has_permission(
        self,
        subject_id: str,
        permission: str,
        *,
        resource: typing.Any | None = None,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> bool:
        """Check if a subject has a specific permission.

        Args:
            subject_id: The subject attempting the action
            permission: The permission required (e.g., "user:read")
            resource: The resource being accessed (optional)
            scope_type: The scope the action happens in. Without one, only
                global roles count: `admin` of one team isn't admin everywhere.
                With one, roles in that scope count, and global ones too.
            scope_id: The scope's ID, required with any scope but global.
            context: Additional context for policy evaluation

        Returns:
            True if the subject has the permission

        Raises:
            ValueError: If a non-global scope comes without its ID.
        """
        roles = await self._roles_applying(subject_id, scope_type, scope_id)

        # Policies first: a DENY (an IP rule, a tenant rule) overrides any role.
        # A RolePolicy is sync, so it can't load the roles: it holds them for
        # this check only (no await in between, so no other check sees them).
        role_policies = [
            policy
            for policy in self.policy_chain.policies
            if isinstance(policy, RolePolicy)
        ]
        for policy in role_policies:
            policy.set_roles(subject_id, roles)
        try:
            decided = self.policy_chain.decide(
                subject_id=subject_id,
                action=permission,
                resource=resource,
                context=context,
            )
        finally:
            for policy in role_policies:
                policy.forget_roles(subject_id)
        if decided != PolicyResult.ABSTAIN:
            return decided == PolicyResult.ALLOW

        required = Permission.parse(permission)
        if any(role.has_permission(required) for role in roles):
            return True
        return not self.policy_chain.default_deny

    async def _roles_applying(
        self, subject_id: str, scope_type: ScopeType | None, scope_id: str | None
    ) -> list[Role]:
        """The subject's global roles, and those in the given scope."""
        _require_scope_id(scope_type, scope_id)
        roles = await self.role_service.get_subject_roles(
            subject_id, scope_type=ScopeType.GLOBAL
        )
        if scope_type in {None, ScopeType.GLOBAL}:
            return roles
        return roles + await self.role_service.get_subject_roles(
            subject_id, scope_type=scope_type, scope_id=scope_id
        )

    async def require_permission(
        self,
        subject_id: str,
        permission: str,
        *,
        resource: typing.Any | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> None:
        """Require that a subject has a specific permission.

        Args:
            subject_id: The subject attempting the action
            permission: The permission required
            resource: The resource being accessed (optional)
            resource_type: Type of resource for error message (optional)
            resource_id: ID of resource for error message (optional)
            scope_type: Filter roles by scope type (optional)
            scope_id: Filter roles by scope ID (optional)
            context: Additional context for policy evaluation

        Raises:
            PermissionDenied: If the subject lacks the permission
        """
        has_perm = await self.has_permission(
            subject_id,
            permission,
            resource=resource,
            scope_type=scope_type,
            scope_id=scope_id,
            context=context,
        )

        if not has_perm:
            raise PermissionDenied(
                permission=permission,
                subject_id=subject_id,
                resource_type=resource_type,
                resource_id=resource_id,
            )

    async def can(
        self,
        subject_id: str,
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
        subject_id: str,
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
