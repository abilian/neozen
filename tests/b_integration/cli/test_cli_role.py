"""`neozen role`."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.storage.sqlalchemy import Subject, role_service
from neozen.storage.sqlalchemy.models import Group, GroupMembership, GroupRoleAssignment

from .conftest import run_json

pytestmark = pytest.mark.usefixtures("subject")


@pytest.fixture
def subject() -> None:
    """The subject the assignments below are for."""

    async def create(session: AsyncSession) -> int:
        session.add(Subject(id="s1", email="s1@example.com", is_active=True))
        return 0

    in_session(create)


def test_init_creates_the_builtin_roles(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["role", "init"]) == 0
    assert main(["role", "init"]) == 0  # idempotent

    roles = run_json(capsys, "role", "list")["roles"]

    assert "admin" in {r["name"] for r in roles}
    assert all(r["is_system"] for r in roles)


def test_create_assign_show_revoke(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["role", "create", "-n", "editor", "-p", "post:read", "-p", "post:write"])
        == 0
    )
    assert main(["role", "assign", "-s", "s1", "-r", "editor"]) == 0

    shown = run_json(capsys, "role", "show-subject", "s1")
    [editor] = shown["roles"]
    assert editor["name"] == "editor"
    assert sorted(editor["permissions"]) == ["post:read", "post:write"]

    assert main(["role", "revoke", "-s", "s1", "-r", "editor"]) == 0
    assert run_json(capsys, "role", "show-subject", "s1")["roles"] == []


def test_a_scoped_assignment_carries_its_scope(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])
    capsys.readouterr()

    assert (
        main([
            "role",
            "assign",
            "-s",
            "s1",
            "-r",
            "editor",
            "--scope-type",
            "organization",
            "--scope-id",
            "t1",
        ])
        == 0
    )

    out, _ = capsys.readouterr()
    assert "organization" in out
    assert "Scope ID: t1" in out


def _cli(action: str, *options: str) -> int:
    return main(["role", action, "-s", "s1", "-r", "editor", *options])


def test_a_role_in_an_organization_and_on_a_resource(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])
    in_agency = ["--scope-type", "organization", "--scope-id", "agency"]
    on_project = ["--scope-type", "resource", "--scope-id", "42"]
    typed = [*on_project, "--resource-type", "project"]

    assert _cli("assign", *in_agency) == 0
    assert _cli("assign", *typed) == 0
    capsys.readouterr()
    assert main(["role", "show-subject", "s1"]) == 0
    shown = capsys.readouterr().out
    assert "editor in organization agency" in shown
    assert "editor in project 42" in shown

    assert _cli("revoke", *on_project) == 1  # one without a type isn't there
    assert _cli("revoke", *typed) == 0
    [left] = run_json(capsys, "role", "show-subject", "s1")["roles"]
    assert (left["scope_type"], left["scope_id"]) == ("organization", "agency")


@pytest.mark.parametrize(
    "options",
    [
        ["--resource-type", "project"],
        ["--scope-type", "resource", "--resource-type", "project"],
        ["--scope-type", "organization", "--scope-id", "o", "--resource-type", "p"],
        ["--scope-type", "organization"],
    ],
    ids=["type alone", "no id", "organization of a type", "no organization"],
)
def test_a_place_that_isnt_one_is_refused(
    capsys: pytest.CaptureFixture[str], options: list[str]
) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])

    assert _cli("assign", *options) == 1
    assert run_json(capsys, "role", "show-subject", "s1")["roles"] == []


def test_a_role_needs_a_permission(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["role", "create", "-n", "empty"]) == 1
    assert "At least one permission" in capsys.readouterr().err


def test_an_unknown_subject_is_named(capsys: pytest.CaptureFixture[str]) -> None:
    """It used to say "A foreign key is missing or invalid"."""
    main(["role", "create", "-n", "editor", "-p", "post:read"])
    capsys.readouterr()

    assert main(["role", "assign", "-s", "nobody", "-r", "editor"]) == 1
    assert "Subject not found: 'nobody'" in capsys.readouterr().err


def test_a_duplicate_role_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])

    assert main(["role", "create", "-n", "editor", "-p", "post:read"]) == 1
    assert len(run_json(capsys, "role", "list")["roles"]) == 1


def test_delete(capsys: pytest.CaptureFixture[str]) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])

    assert main(["role", "delete", "editor"]) == 0
    assert run_json(capsys, "role", "list")["roles"] == []


def test_a_role_including_another_holds_its_permissions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])
    assert main(["role", "create", "-n", "chief", "-i", "editor"]) == 0
    assert "Includes:    editor" in capsys.readouterr().out

    chief = next(
        r for r in run_json(capsys, "role", "list")["roles"] if r["name"] == "chief"
    )
    assert chief["permissions"] == ["post:read"]
    assert chief["includes"] == ["editor"]

    assert main(["role", "delete", "editor"]) == 1
    assert "included by chief" in capsys.readouterr().err


def test_the_table_shortens_long_permission_lists(
    capsys: pytest.CaptureFixture[str],
) -> None:
    perms = ["post:read", "post:write", "post:delete", "user:read", "user:write"]
    assert (
        main(["role", "create", "-n", "busy", *[a for p in perms for a in ("-p", p)]])
        == 0
    )
    capsys.readouterr()

    main(["role", "list"])

    assert "(+2 more)" in capsys.readouterr().out


def test_roles_through_a_group_say_which(capsys: pytest.CaptureFixture[str]) -> None:
    main(["role", "create", "-n", "editor", "-p", "post:read"])
    main(["role", "init"])

    async def through_sales(session: AsyncSession) -> int:
        session.add(Group(id="sales", name="Sales"))
        await session.flush()
        session.add(GroupMembership(id="m1", group_id="sales", subject_id="s1"))
        for role in ("editor", "superuser"):  # a group can't hold the second
            role_id = (await role_service(session).get_role(role)).id
            session.add(GroupRoleAssignment(id=role, group_id="sales", role_id=role_id))
        return 0

    in_session(through_sales)
    capsys.readouterr()

    [editor] = run_json(capsys, "role", "show-subject", "s1")["roles"]
    assert (editor["name"], editor["group_id"]) == ("editor", "sales")
    assert main(["role", "show-subject", "s1"]) == 0
    assert "editor, through group sales" in capsys.readouterr().out
