"""Authorization module for NeoZen.

Provides role-based access control (RBAC) and policy-based authorization.
"""

from __future__ import annotations

from neozen.core.authz.decision import (
    Decision,
    Reason,
    ReasonKind,
    TokenGrant,
    decide,
    granting,
    in_scopes,
)
from neozen.core.authz.exceptions import (
    AuthorizationError,
    GroupRoleError,
    PermissionDenied,
    RoleAlreadyExists,
    RoleAssignmentNotFound,
    RoleIncluded,
    RoleNotFound,
    SystemRoleError,
)
from neozen.core.authz.models import (
    ANONYMOUS,
    BUILTIN_ROLES,
    GROUPS_CANT_HOLD,
    MANAGE_GROUP,
    OWNER_ROLE,
    Anonymous,
    GrantedScopes,
    HeldRole,
    Permission,
    Principal,
    Role,
    RoleAssignment,
    Scope,
    ScopeType,
    expand_roles,
    group_may_hold,
    group_scope,
    organization,
    resource,
)
from neozen.core.authz.policy import (
    NamedPolicy,
    OwnerPolicy,
    Policy,
    PolicyChain,
    PolicyResult,
)
from neozen.core.authz.services import (
    AuthorizationService,
    RoleService,
)

__all__ = [
    # Models
    "ANONYMOUS",
    "BUILTIN_ROLES",
    "GROUPS_CANT_HOLD",
    "MANAGE_GROUP",
    "OWNER_ROLE",
    "Anonymous",
    "GrantedScopes",
    "HeldRole",
    "Permission",
    "Principal",
    "Role",
    "RoleAssignment",
    "Scope",
    "ScopeType",
    "expand_roles",
    "group_may_hold",
    "group_scope",
    "organization",
    "resource",
    # Exceptions
    "AuthorizationError",
    "GroupRoleError",
    "PermissionDenied",
    "RoleAlreadyExists",
    "RoleAssignmentNotFound",
    "RoleIncluded",
    "RoleNotFound",
    "SystemRoleError",
    # Decisions
    "Decision",
    "Reason",
    "ReasonKind",
    "TokenGrant",
    "decide",
    "granting",
    "in_scopes",
    # Policy
    "NamedPolicy",
    "OwnerPolicy",
    "Policy",
    "PolicyChain",
    "PolicyResult",
    # Services
    "AuthorizationService",
    "RoleService",
]
