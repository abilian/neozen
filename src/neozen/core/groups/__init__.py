"""Group management for NeoZen.

Provides groups (collections of subjects), group memberships, and an
invitation system with token-based acceptance.

Groups are distinct from roles:
- Roles grant permissions
- Groups organize subjects (departments, teams, projects)

A group is kept by administrators, or by a directory or a rule of the
application's (`managed_by`), which alone changes it.
"""

from __future__ import annotations

from neozen.core.groups.grants import InvitationGrants
from neozen.core.groups.invitations import (
    Invitation,
    InvitationAlreadyUsedError,
    InvitationConfig,
    InvitationEmailError,
    InvitationError,
    InvitationExpiredError,
    InvitationNotAllowedError,
    InvitationNotFoundError,
    InvitationRepository,
    InvitationService,
    InvitationStatus,
)
from neozen.core.groups.models import (
    Group,
    GroupMembership,
    GroupMembershipRepository,
    GroupRepository,
    GroupRole,
    MembersChange,
)
from neozen.core.groups.service import GroupService, ManagedGroupError

__all__ = [
    "Group",
    "GroupMembership",
    "GroupMembershipRepository",
    "GroupRepository",
    "GroupRole",
    "GroupService",
    "Invitation",
    "InvitationAlreadyUsedError",
    "InvitationConfig",
    "InvitationEmailError",
    "InvitationError",
    "InvitationExpiredError",
    "InvitationGrants",
    "InvitationNotAllowedError",
    "InvitationNotFoundError",
    "InvitationRepository",
    "InvitationService",
    "InvitationStatus",
    "ManagedGroupError",
    "MembersChange",
]
