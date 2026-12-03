"""Shared permission checking utilities.

Provides common permission checking functionality used by framework-specific guards/decorators.
"""

from __future__ import annotations

import typing

from neozen.core.authz import HeldRole, Permission, decide

if typing.TYPE_CHECKING:
    from neozen.core.authz.decision import TokenGrant
    from neozen.core.authz.models import Principal, Role
    from neozen.core.authz.policy import Policy


def check_user_permission(user: typing.Any, required_permission: str) -> bool:
    """Check if a user has a specific permission.

    This function handles permission checking in a consistent way across frameworks.
    It first tries the `has_permission` method if available, then falls back to
    checking the `permissions` attribute.

    Args:
        user: The user/subject object to check permissions for.
        required_permission: The permission string to check (e.g., "users:read").

    Returns:
        True if the user has the permission, False otherwise.
    """
    required = Permission.parse(required_permission)

    # Try has_permission method first
    if hasattr(user, "has_permission"):
        return user.has_permission(required)

    # Fall back to checking permissions attribute
    user_perms = getattr(user, "permissions", [])
    for user_perm_str in user_perms:
        user_perm = Permission.parse(user_perm_str)
        if user_perm.matches(required):
            return True

    return False


def check_user_permissions(
    user: typing.Any, required_permissions: typing.Iterable[str]
) -> str | None:
    """Check if a user has all required permissions.

    Args:
        user: The user/subject object to check permissions for.
        required_permissions: Iterable of permission strings to check.

    Returns:
        The first missing permission string, or None if all permissions are granted.
    """
    for perm_str in required_permissions:
        if not check_user_permission(user, perm_str):
            return perm_str
    return None


def check_user_role(user: typing.Any, required_role: str) -> bool:
    """Check if a user has a specific role.

    Args:
        user: The user/subject object to check roles for.
        required_role: The role name to check.

    Returns:
        True if the user has the role, False otherwise.
    """
    # Try has_role method first
    if hasattr(user, "has_role"):
        return user.has_role(required_role)

    # Fall back to checking roles attribute
    user_roles = getattr(user, "roles", [])
    return required_role in user_roles


def check_user_roles_any(
    user: typing.Any, required_roles: typing.Iterable[str]
) -> bool:
    """Check if a user has at least one of the required roles.

    Args:
        user: The user/subject object to check roles for.
        required_roles: Iterable of role names (user needs at least one).

    Returns:
        True if the user has at least one role, False otherwise.
    """
    return any(check_user_role(user, role) for role in required_roles)


def holds_any_role(
    held: typing.Iterable[Role] | None,
    user: typing.Any,
    roles: typing.Iterable[str],
) -> bool:
    """Whether the signed-in subject holds at least one of `roles`.

    A role counts with those it includes. `held` is the subject's roles
    from the app's role service, or None
    when it has none: then the user object answers, through its own
    `has_role` or `roles`.
    """
    if held is None:
        return check_user_roles_any(user, roles)
    return not {name for role in held for name in role.names}.isdisjoint(roles)


def missing_permission(
    held: typing.Iterable[Role] | None,
    user: typing.Any,
    permissions: typing.Iterable[str],
    *,
    subject_id: Principal,
    policies: typing.Iterable[Policy] = (),
    token: TokenGrant | None = None,
) -> str | None:
    """The first of `permissions` the signed-in subject lacks, or None.

    Decided as `AuthorizationService.has_permission` decides (`decide`):
    any policy's DENY wins, then a policy's ALLOW or a role. A guard has no
    resource, so the roles are the global ones. `held` as for
    `holds_any_role`; without a role service the user object's
    `has_permission` or `permissions` stand for the roles, and the policies
    still apply. Through an API token (`token`), its scopes must grant each
    permission too.
    """
    roles = [] if held is None else [HeldRole(role) for role in held]
    policies = list(policies)
    for permission in permissions:
        decision = decide(roles, policies, subject_id, permission, token=token)
        if decision.allowed:
            continue
        if (
            held is None
            and not decision.denied_by_policy
            and not decision.refused_by_token
            and check_user_permission(user, permission)
        ):
            continue
        return permission
    return None


__all__ = [
    "check_user_permission",
    "check_user_permissions",
    "check_user_role",
    "check_user_roles_any",
    "holds_any_role",
    "missing_permission",
]
