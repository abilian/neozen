"""Group commands: a group that is a workspace becomes an organization."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from neozen.cli.database import in_session
from neozen.core.organizations import APPLICATION, resources_unknown
from neozen.storage.sqlalchemy import organization_service
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
    GroupRoleAssignmentRepository,
    InvitationRepository,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


@dataclass(frozen=True)
class Moved:
    """What `to-organization` did, and what it leaves to redo."""

    organization_id: str
    name: str
    slug: str
    members: int
    owners: int
    admins: int
    # What the group had that the organization doesn't: role names with where
    # they applied, and the pending invitations that add to the group.
    roles: tuple[str, ...]
    invitations: tuple[str, ...]


async def _to_organization(
    session: AsyncSession,
    group_id: str,
    *,
    slug: str,
    name: str | None,
    admins_as: str | None,
) -> Moved:
    """Make an organization of a group's members; the group stays as it was.

    Raises:
        ValueError: No such group, one kept by a directory or already an
            organization's, one without an owner, or admins without
            `admins_as`: no role is taken by its name.
    """
    group = await GroupRepository(session=session).get_by_id(group_id)
    if group is None:
        msg = f"No group {group_id}"
        raise ValueError(msg)
    if group.managed_by is not None:
        msg = f"The group is kept by {group.managed_by}, which has no owners"
        raise ValueError(msg)
    if group.organization_id is not None:
        msg = f"The group is the organization {group.organization_id}'s already"
        raise ValueError(msg)
    members = await GroupMembershipRepository(session=session).list_for_group(group_id)
    owners = sorted(m.subject_id for m in members if m.role == "owner")
    admins = sorted(m.subject_id for m in members if m.role == "admin")
    if not owners:
        msg = "The group has no owner, for the organization to have one"
        raise ValueError(msg)
    if admins and admins_as is None:
        msg = (
            f"The group has admins ({', '.join(admins)}): say which role they "
            "get in the organization with --admins-as"
        )
        raise ValueError(msg)

    organizations = organization_service(session, resources_in=resources_unknown)
    await organizations.roles.ensure_builtin_roles()
    created = await organizations.create(name or group.name, slug, owner_id=owners[0])
    for owner in owners[1:]:
        await organizations.add_owner(created.id, owner, actor_id=APPLICATION)
    for member in members:
        if member.subject_id in owners:
            continue
        roles = [admins_as] if member.subject_id in admins and admins_as else []
        await organizations.add_member(
            created.id, member.subject_id, actor_id=APPLICATION, roles=roles
        )

    role_names = {r.id: r.name for r in await organizations.roles.list_roles()}
    given = await GroupRoleAssignmentRepository(session=session).get_many_by(
        group_id=group_id
    )
    pending = await InvitationRepository(session=session).get_many_by(status="pending")
    return Moved(
        organization_id=created.id,
        name=created.name,
        slug=slug,
        members=len(members),
        owners=len(owners),
        admins=len(admins),
        roles=tuple(
            f"{role_names.get(g.role_id, g.role_id)} "
            + (
                "everywhere"
                if g.scope_id is None
                else f"in {g.resource_type or g.scope_type.value} {g.scope_id}"
            )
            for g in given
        ),
        invitations=tuple(
            f"{invitation.id}, to {invitation.email}"
            for invitation in pending
            if group_id in json.loads(invitation.group_ids_json or "[]")
        ),
    )


def to_organization(args: argparse.Namespace) -> int:
    """Make an organization of a group that is a workspace."""

    async def run(session: AsyncSession) -> Moved:
        return await _to_organization(
            session,
            args.group_id,
            slug=args.slug,
            name=args.name,
            admins_as=args.admins_as,
        )

    moved = in_session(run)
    print(
        f"Organization '{moved.name}' ({moved.slug}, {moved.organization_id}): "
        f"{moved.members} members, {moved.owners} owners, {moved.admins} admins"
        + (f" as {args.admins_as}" if moved.admins else "")
    )
    print("The group stays as it was.")
    if moved.roles or moved.invitations:
        print("To redo by hand, if they should apply in the organization:")
        for role in moved.roles:
            print(f"  the group's role {role}")
        for invitation in moved.invitations:
            print(f"  the pending invitation {invitation}, which adds to the group")
    return 0
