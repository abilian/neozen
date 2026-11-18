"""HTTP adapters for SCIM 2.0 endpoints.

These adapters are framework-agnostic. The framework integration
layer is responsible for:
- Routing HTTP methods (GET/POST/PUT/PATCH/DELETE) to the right
  handler method
- Authorization: only the identity provider's provisioning client may
  call them, which `neozen.core.scim.may_provision` checks on an
  introspected bearer token
- Parsing JSON bodies and query parameters
- Returning JSON responses with `application/scim+json` content type
"""

from __future__ import annotations

from neozen.web.scim.discovery import (
    DiscoveryEndpoints,
    ResourceTypeDescriptor,
    ServiceProviderConfig,
)
from neozen.web.scim.groups_endpoint import GroupsEndpoint
from neozen.web.scim.users_endpoint import UsersEndpoint

__all__ = [
    "DiscoveryEndpoints",
    "GroupsEndpoint",
    "ResourceTypeDescriptor",
    "ServiceProviderConfig",
    "UsersEndpoint",
]
