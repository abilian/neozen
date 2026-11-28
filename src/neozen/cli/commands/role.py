"""Role management commands."""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.core.utils import ensure_utc

if TYPE_CHECKING:
    from neozen.core.authz.services import RoleService


def _role_service(session: AsyncSession) -> RoleService:
    """A role service on the CLI's database session."""
    from neozen.storage.sqlalchemy import role_service  # ruff: ignore[import-outside-top-level]

    return role_service(session)


async def _create_role(
    session: AsyncSession,
    name: str,
    permissions: list[str],
    description: str,
) -> dict:
    """Create a new role in the database."""
    service = _role_service(session)

    role = await service.create_role(
        name=name,
        permissions=permissions,
        description=description,
    )

    return {
        "id": role.id,
        "name": role.name,
        "description": role.description,
        "permissions": role.permissions.split(",") if role.permissions else [],
        "is_system": role.is_system,
    }


async def _list_roles(session: AsyncSession) -> list[dict]:
    """List all roles from the database."""
    service = _role_service(session)

    roles = await service.list_roles()

    return [
        {
            "id": r.id,
            "name": r.name,
            "description": r.description,
            "permissions": r.permissions.split(",") if r.permissions else [],
            "is_system": r.is_system,
        }
        for r in roles
    ]


async def _delete_role(session: AsyncSession, name: str) -> None:
    """Delete a role from the database."""
    service = _role_service(session)

    await service.delete_role(name)


async def _assign_role(
    session: AsyncSession,
    subject_id: str,
    role_name: str,
    place: dict[str, Any],
) -> dict:
    """Assign a role to a subject."""
    from neozen.storage.sqlalchemy import SubjectRepository  # ruff: ignore[import-outside-top-level]

    if not await SubjectRepository(session=session).exists(id=subject_id):
        msg = f"Subject not found: {subject_id!r}"
        raise ValueError(msg)
    service = _role_service(session)

    assignment = await service.assign_role(
        subject_id=subject_id, role_name=role_name, **place
    )

    return {
        "id": assignment.id,
        "subject_id": assignment.subject_id,
        "role_id": assignment.role_id,
        "scope_type": str(assignment.scope_type),
        "scope_id": assignment.scope_id,
        "resource_type": assignment.resource_type,
    }


@contextmanager
def _told_of_teams(args: argparse.Namespace) -> Generator[None]:
    """Say that `--scope-type team` goes in 0.15: a library's warning doesn't
    reach whoever runs a command, so the command says it, once."""
    if args.scope_type != "team":
        yield
        return
    print(
        "Warning: --scope-type team goes in NeoZen 0.15: use organization, or "
        "resource with --resource-type.",
        file=sys.stderr,
    )
    with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
        yield


def _place(args: argparse.Namespace) -> dict[str, Any]:
    """Where the role applies, as `RoleService` takes it.

    Raises:
        ValueError: A resource type without a resource.
    """
    from neozen.core.authz.models import Scope, ScopeType  # ruff: ignore[import-outside-top-level]

    scope_type = ScopeType(args.scope_type)
    if args.resource_type is None:
        return {"scope_type": scope_type, "scope_id": args.scope_id}
    if args.scope_id is None:
        msg = "--resource-type needs --scope-type resource and a --scope-id"
        raise ValueError(msg)
    return {"scope": Scope(scope_type, args.scope_id, args.resource_type)}


async def _revoke_role(
    session: AsyncSession,
    subject_id: str,
    role_name: str,
    place: dict[str, Any],
) -> None:
    """Revoke a role from a subject."""
    await _role_service(session).revoke_role(
        subject_id=subject_id, role_name=role_name, **place
    )


async def _list_subject_roles(session: AsyncSession, subject_id: str) -> list[dict]:
    """List roles assigned to a subject, and where each applies."""
    service = _role_service(session)
    roles = {role.id: role for role in await service.list_roles()}
    now = datetime.now(UTC)

    held = [
        (None, a) for a in await service.get_subject_role_assignments(subject_id)
    ] + [(a.group_id, a) for a in await service.get_group_role_assignments(subject_id)]
    return [
        {
            "id": role.id,
            "name": role.name,
            "permissions": role.get_permissions_list(),
            "is_system": role.is_system,
            "scope_type": str(assignment.scope_type),
            "scope_id": assignment.scope_id,
            "resource_type": getattr(assignment, "resource_type", None),
            "group_id": group_id,
        }
        for group_id, assignment in held
        if assignment.expires_at is None or ensure_utc(assignment.expires_at) > now
        if (role := roles.get(assignment.role_id)) is not None
    ]


async def _init_builtin_roles(session: AsyncSession) -> list[str]:
    """Initialize built-in roles."""
    service = _role_service(session)

    await service.ensure_builtin_roles()

    roles = await service.list_roles()
    return [r.name for r in roles if r.is_system]


def create(args: argparse.Namespace) -> int:
    """Create a new role."""
    name = args.name
    permissions: list[str] = args.permissions or []
    description = args.description or ""

    if not permissions:
        print("Error: At least one permission is required.", file=sys.stderr)
        return 1

    async def run(session: AsyncSession) -> dict[str, Any]:
        return await _create_role(session, name, permissions, description)

    try:
        result = in_session(run)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    # Once committed: a failed commit must not have said "created".
    print("Role created successfully!")
    print(f"  ID:          {result['id']}")
    print(f"  Name:        {result['name']}")
    print(f"  Description: {result['description'] or '(none)'}")
    print(f"  Permissions: {', '.join(result['permissions'])}")
    return 0


def list_roles(args: argparse.Namespace) -> int:
    """List all roles."""
    output_format = args.format

    async def run(session: AsyncSession) -> int:
        roles = await _list_roles(session)

        if output_format == "json":
            print(json.dumps({"roles": roles}, indent=2, default=str))
        else:
            print("Roles")
            print("-" * 80)
            if not roles:
                print("(No roles found)")
            else:
                print(f"{'Name':<20} {'Description':<30} {'System':<8} {'Permissions'}")
                print("-" * 80)
                for r in roles:
                    system = "Yes" if r["is_system"] else "No"
                    perms = ", ".join(r["permissions"][:3])
                    if len(r["permissions"]) > 3:
                        perms += f" (+{len(r['permissions']) - 3} more)"
                    print(
                        f"{r['name']:<20} {(r['description'] or '-')[:30]:<30} {system:<8} {perms}"
                    )
            print()
            print(f"Total: {len(roles)} role(s)")

        return 0

    return in_session(run)


def delete(args: argparse.Namespace) -> int:
    """Delete a role."""
    name = args.name

    async def run(session: AsyncSession) -> int:
        await _delete_role(session, name)
        print(f"Role '{name}' deleted successfully.")
        return 0

    return in_session(run)


def assign(args: argparse.Namespace) -> int:
    """Assign a role to a subject."""
    subject_id = args.subject_id
    role_name = args.role

    async def run(session: AsyncSession) -> int:
        with _told_of_teams(args):
            result = await _assign_role(session, subject_id, role_name, _place(args))
        print("Role assigned successfully!")
        print(f"  Subject: {result['subject_id']}")
        print(f"  Role:    {result['role_id']}")
        print(f"  Scope:   {result['scope_type']}")
        if result["scope_id"]:
            print(f"  Scope ID: {result['scope_id']}")
        if result["resource_type"]:
            print(f"  Resource type: {result['resource_type']}")
        return 0

    return in_session(run)


def revoke(args: argparse.Namespace) -> int:
    """Revoke a role from a subject."""
    subject_id = args.subject_id
    role_name = args.role

    async def run(session: AsyncSession) -> int:
        with _told_of_teams(args):
            await _revoke_role(session, subject_id, role_name, _place(args))
        print(f"Role '{role_name}' revoked from subject '{subject_id}'.")
        return 0

    return in_session(run)


def _where(assigned: dict) -> str:
    """Where a role applies, nothing for everywhere."""
    if assigned["scope_type"] == "global":
        return ""
    kind = assigned["resource_type"] or assigned["scope_type"]
    return f" in {kind} {assigned['scope_id']}"


def show_subject(args: argparse.Namespace) -> int:
    """Show roles for a subject."""
    subject_id = args.subject_id
    output_format = args.format

    async def run(session: AsyncSession) -> int:
        roles = await _list_subject_roles(session, subject_id)

        if output_format == "json":
            print(json.dumps({"subject_id": subject_id, "roles": roles}, indent=2))
        else:
            print(f"Roles for subject: {subject_id}")
            print("-" * 60)
            if not roles:
                print("(No roles assigned)")
            else:
                for r in roles:
                    system = " (system)" if r["is_system"] else ""
                    group = f", through group {r['group_id']}" if r["group_id"] else ""
                    print(f"  - {r['name']}{system}{_where(r)}{group}")
                    print(f"    Permissions: {', '.join(r['permissions'])}")
            print()
            print(f"Total: {len(roles)} role(s)")

        return 0

    return in_session(run)


def init(args: argparse.Namespace) -> int:
    """Initialize built-in roles."""

    async def run(session: AsyncSession) -> int:
        roles = await _init_builtin_roles(session)
        print("Built-in roles initialized successfully!")
        for name in roles:
            print(f"  - {name}")
        return 0

    return in_session(run)
