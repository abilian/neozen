"""Organizations: a unit people belong to, with roles in it.

`OrganizationService` keeps their members and owners, and gives roles in them
and on the application's resources (`neozen.core.authz.Scope`).
"""

from __future__ import annotations

from neozen.core.organizations.exceptions import (
    LastOwnerError,
    NotAMemberError,
    OrganizationError,
    OrganizationExistsError,
    OrganizationNotFoundError,
    ResourcesUnknownError,
)
from neozen.core.organizations.models import (
    APPLICATION,
    Actor,
    Grant,
    Invited,
    Organization,
    OrganizationMembership,
    OrganizationMembershipRepository,
    OrganizationRepository,
    ResourcesIn,
)
from neozen.core.organizations.service import (
    OrganizationService,
    no_resources,
    resources_unknown,
)

__all__ = [
    "APPLICATION",
    "Actor",
    "Grant",
    "Invited",
    "LastOwnerError",
    "NotAMemberError",
    "Organization",
    "OrganizationError",
    "OrganizationExistsError",
    "OrganizationMembership",
    "OrganizationMembershipRepository",
    "OrganizationNotFoundError",
    "OrganizationRepository",
    "OrganizationService",
    "ResourcesIn",
    "ResourcesUnknownError",
    "no_resources",
    "resources_unknown",
]
