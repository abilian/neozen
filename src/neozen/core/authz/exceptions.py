"""Authorization exceptions."""

from __future__ import annotations

import typing

from neozen.core.exceptions import NeoZenException

if typing.TYPE_CHECKING:
    from neozen.core.authz.decision import Decision


class AuthorizationError(NeoZenException):
    """Base exception for authorization errors."""


class PermissionDenied(AuthorizationError):
    """Raised when a subject lacks the required permission.

    Attributes:
        decision: Why, when a decision was made: the policies that denied, or
            the default when nothing granted it
    """

    def __init__(
        self,
        permission: str,
        subject_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        *,
        decision: Decision | None = None,
    ) -> None:
        self.permission = permission
        self.subject_id = subject_id
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.decision = decision

        if resource_type and resource_id:
            message = (
                f"Permission denied: '{permission}' on {resource_type}/{resource_id}"
            )
        else:
            message = f"Permission denied: '{permission}'"

        super().__init__(message)


class RoleNotFound(AuthorizationError):
    """Raised when a requested role does not exist."""

    def __init__(self, role_name: str) -> None:
        self.role_name = role_name
        super().__init__(f"Role not found: '{role_name}'")


class RoleAlreadyExists(AuthorizationError):
    """Raised when trying to create a role that already exists."""

    def __init__(self, role_name: str) -> None:
        self.role_name = role_name
        super().__init__(f"Role already exists: '{role_name}'")


class RoleAssignmentNotFound(AuthorizationError):
    """Raised when a role assignment does not exist."""

    def __init__(
        self, subject_id: str, role_name: str, *, holder: str = "subject"
    ) -> None:
        self.subject_id = subject_id
        self.role_name = role_name
        super().__init__(f"Role '{role_name}' not assigned to {holder} '{subject_id}'")


class GroupRoleError(AuthorizationError):
    """A role that a group can't hold (`group_may_hold`)."""

    def __init__(self, role_name: str) -> None:
        self.role_name = role_name
        super().__init__(
            f"A group can't hold the role '{role_name}': it gives power over "
            "the installation or an organization"
        )


class RoleIncluded(AuthorizationError):
    """A role that others include can't be deleted."""

    def __init__(self, role_name: str, includers: list[str]) -> None:
        self.role_name = role_name
        self.includers = includers
        super().__init__(
            f"Role '{role_name}' is included by {', '.join(includers)}: "
            "remove it from them first"
        )


class SystemRoleError(AuthorizationError):
    """Raised when trying to modify a system role."""

    def __init__(self, role_name: str, operation: str) -> None:
        self.role_name = role_name
        self.operation = operation
        super().__init__(f"Cannot {operation} system role: '{role_name}'")
