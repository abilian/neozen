"""Organization exceptions."""

from __future__ import annotations

from neozen.core.exceptions import NeoZenException


class OrganizationError(NeoZenException):
    """Base exception for organization operations."""


class OrganizationNotFoundError(OrganizationError):
    """Raised when there is no such organization."""

    def __init__(self, organization_id: str) -> None:
        super().__init__(f"Organization not found: '{organization_id}'")


class OrganizationExistsError(OrganizationError):
    """Raised when an organization has the slug already."""

    def __init__(self, slug: str) -> None:
        super().__init__(f"An organization has the slug '{slug}' already")


class NotAMemberError(OrganizationError):
    """Raised when a subject doesn't belong to the organization."""

    def __init__(self, subject_id: str, organization_id: str) -> None:
        super().__init__(
            f"'{subject_id}' isn't a member of the organization '{organization_id}'"
        )


class ForeignGroupError(OrganizationError):
    """Raised when a role in an organization goes to another's group."""

    def __init__(self, group_id: str, organization_id: str) -> None:
        super().__init__(
            f"A role in the organization '{organization_id}' goes to its own "
            f"groups: '{group_id}' isn't one"
        )


class KeptGroupError(OrganizationError):
    """Raised when someone would be put in charge of a group a directory keeps."""

    def __init__(self, name: str, keeper: str) -> None:
        super().__init__(
            f"Nobody is in charge of the group '{name}': {keeper} keeps it"
        )


class GroupNotFoundError(OrganizationError):
    """Raised when there is no such group."""

    def __init__(self, group_id: str) -> None:
        super().__init__(f"Group not found: '{group_id}'")


class LastOwnerError(OrganizationError):
    """Raised when the change would leave an organization without an owner."""

    def __init__(self) -> None:
        super().__init__(
            "This is the organization's last active owner; make another one first."
        )


class ResourcesUnknownError(OrganizationError):
    """Raised when a membership can't end without asking the application."""

    def __init__(self) -> None:
        super().__init__(
            "A member holds roles on the application's resources, and only the "
            "application knows which are the organization's: do it there."
        )


__all__ = [
    "LastOwnerError",
    "NotAMemberError",
    "OrganizationError",
    "OrganizationExistsError",
    "OrganizationNotFoundError",
    "ResourcesUnknownError",
]
