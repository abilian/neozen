"""`neozen group to-organization`: a workspace group becomes an organization."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.core.organizations import resources_unknown
from neozen.storage.sqlalchemy import Subject, organization_service, role_service
from neozen.storage.sqlalchemy.models import (
    Group,
    GroupMembership,
    GroupRoleAssignment,
    Invitation,
    Organization,
)

PEOPLE = {"ann": "owner", "bob": "admin", "cid": "member"}


def _workspace(*, managed_by: str | None = None, **people: str) -> None:
    """A group from 0.13: its owner, its admin, a member, a role, an invitation."""

    async def make(session: AsyncSession) -> int:
        roles = role_service(session)
        await roles.ensure_builtin_roles()
        await roles.create_role("editor", ["doc:write"])
        session.add_all(Subject(id=s, email=f"{s}@example.com") for s in PEOPLE)
        session.add(Group(id="eng", name="Engineering", managed_by=managed_by))
        await session.flush()
        session.add_all(
            GroupMembership(id=f"m-{s}", group_id="eng", subject_id=s, role=role)
            for s, role in (people or PEOPLE).items()
        )
        session.add(
            GroupRoleAssignment(
                id="ga", group_id="eng", role_id=(await roles.get_role("editor")).id
            )
        )
        session.add(
            Invitation(
                id="inv",
                token_hash="h",
                email="dan@example.com",
                group_ids_json='["eng"]',
                status="pending",
                expires_at=datetime(2030, 1, 1, tzinfo=UTC),
            )
        )
        return 0

    in_session(make)


def _organizations() -> list[dict[str, Any]]:
    async def read(session: AsyncSession) -> list[dict[str, Any]]:
        service = organization_service(session, resources_in=resources_unknown)
        found = []
        for org in (await session.scalars(select(Organization))).all():
            members = {m.subject_id for m in await service.members(org.id)}
            names = {r.id: r.name for r in await service.roles.list_roles()}
            # What each was given in the organization.
            roles = {
                s: sorted(
                    names[a.role_id]
                    for a in await service.roles.get_subject_role_assignments(s)
                    if a.scope_id == org.id
                )
                for s in members
            }
            found.append({
                "slug": org.slug,
                "name": org.name,
                "owners": set(await service.owners(org.id)),
                "members": members,
                "roles": roles,
            })
        return found

    return in_session(read)


def test_the_members_move_and_what_to_redo_is_listed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _workspace()

    code = main([
        "group",
        "to-organization",
        "eng",
        "--slug",
        "eng",
        "--admins-as",
        "editor",
    ])

    assert code == 0
    [org] = _organizations()
    assert (org["slug"], org["name"]) == ("eng", "Engineering")
    assert org["owners"] == {"ann"}
    assert org["members"] == set(PEOPLE)
    assert org["roles"] == {
        "ann": ["organization:owner"],
        "bob": ["editor"],
        "cid": [],
    }
    out = capsys.readouterr().out
    assert "3 members, 1 owners, 1 admins as editor" in out
    assert "the group's role editor everywhere" in out
    assert "the pending invitation inv, to dan@example.com" in out


def test_admins_stop_it_without_a_role_for_them(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No role is taken by its name."""
    _workspace()

    assert main(["group", "to-organization", "eng", "--slug", "eng"]) == 1

    assert "--admins-as" in capsys.readouterr().err
    assert _organizations() == []


@pytest.mark.parametrize(
    ("setup", "said"),
    [
        ({"people": {"bob": "member"}}, "no owner"),
        ({"managed_by": "scim"}, "kept by scim"),
    ],
    ids=["no owner", "a directory's"],
)
def test_refused(
    capsys: pytest.CaptureFixture[str], setup: dict[str, Any], said: str
) -> None:
    people = setup.get("people", {})
    _workspace(managed_by=setup.get("managed_by"), **people)

    assert main(["group", "to-organization", "eng", "--slug", "eng"]) == 1

    assert said in capsys.readouterr().err
    assert _organizations() == []
