"""Who administers the installation, for the console and SCIM to protect alike."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import ColumnElement, or_, select

from neozen.core.authz.models import Permission, ScopeType
from neozen.storage.sqlalchemy.models import (
    Group,
    GroupRoleAssignment,
    Role,
    RoleAssignment,
    Subject,
)
from neozen.storage.sqlalchemy.repositories import begin_on_sqlite

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_scoped_session

    type AnySession = AsyncSession | async_scoped_session[AsyncSession]

# NeoZen role that grants full admin console access (see BUILTIN_ROLES).
SUPERUSER_ROLE = "superuser"
_EVERYTHING = Permission.parse("*:*")


class LastSuperadminError(ValueError):
    """The change would leave nobody able to administer the console."""

    def __init__(self) -> None:
        super().__init__("This is the last active superadmin; appoint another first.")


def in_force() -> list[ColumnElement[bool]]:
    """An assignment enforcement counts: global, and not expired.

    The console's views, the analyzer and the rules below read roles
    through it, so they can't disagree with `has_permission`.
    """
    return [RoleAssignment.scope_type == ScopeType.GLOBAL, _not_expired(RoleAssignment)]


def groups_in_force() -> list[ColumnElement[bool]]:
    """A group's assignment enforcement counts, as `in_force`: of an active
    group, global, and not expired. What a group can't hold is the caller's
    to leave out (`group_may_hold`)."""
    return [
        Group.is_active.is_(True),
        GroupRoleAssignment.scope_type == ScopeType.GLOBAL,
        _not_expired(GroupRoleAssignment),
    ]


def in_organizations() -> list[ColumnElement[bool]]:
    """An assignment in an organization, and not expired."""
    return [
        RoleAssignment.scope_type == ScopeType.ORGANIZATION,
        _not_expired(RoleAssignment),
    ]


def _not_expired(
    assignments: type[RoleAssignment | GroupRoleAssignment],
) -> ColumnElement[bool]:
    return or_(
        assignments.expires_at.is_(None),
        assignments.expires_at > datetime.now(UTC),
    )


async def roles_in_force(session: AnySession, subject_id: str) -> list[Role]:
    """The roles a subject holds in force (`in_force`)."""
    stmt = (
        select(Role)
        .join(RoleAssignment, RoleAssignment.role_id == Role.id)
        .where(RoleAssignment.subject_id == subject_id, *in_force())
    )
    return list((await session.scalars(stmt)).all())


def makes_superadmin(role: Role) -> bool:
    """Whether a role grants ``*:*``, whatever it is called."""
    permissions = map(Permission.parse, role.get_permissions_list())
    return role.name == SUPERUSER_ROLE or any(
        permission.matches(_EVERYTHING) for permission in permissions
    )


async def keep_a_superadmin(session: AnySession, leaving_subject_id: str) -> None:
    """Refuse to remove the last active superadmin.

    Recovering from that takes the command line: the first-run admin is
    only created on an empty database.

    Raises:
        LastSuperadminError: Nobody else is one.
    """
    # Two superadmins removing each other at once would both count two;
    # the lock on the role makes the second wait for the first's commit.
    # SQLite has no row locks: a write begins the transaction there, so that
    # the second waits before it counts.
    await begin_on_sqlite(session)
    await session.execute(
        select(Role.id).where(Role.name == SUPERUSER_ROLE).with_for_update()
    )
    stmt = (
        select(Subject.id)
        .join(RoleAssignment, RoleAssignment.subject_id == Subject.id)
        .join(Role, Role.id == RoleAssignment.role_id)
        .where(
            Role.name == SUPERUSER_ROLE,
            Subject.is_active.is_(True),
            *in_force(),
        )
        .distinct()
    )
    superadmins = set((await session.scalars(stmt)).all())
    if superadmins == {leaving_subject_id}:
        raise LastSuperadminError


__all__ = [
    "SUPERUSER_ROLE",
    "LastSuperadminError",
    "groups_in_force",
    "in_force",
    "in_organizations",
    "keep_a_superadmin",
    "makes_superadmin",
    "roles_in_force",
]
