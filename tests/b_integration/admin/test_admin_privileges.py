"""A plain admin can't make itself, or anyone, superadmin."""

from __future__ import annotations

import pytest
from litestar import Litestar
from pwdlib.hashers.argon2 import Argon2Hasher

from neozen.admin.app import create_admin_app
from neozen.admin.auth import SUPERUSER_ROLE
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService
from neozen.core.authz.models import ScopeType
from neozen.core.utils import generate_id
from neozen.storage.sqlalchemy.models import GroupRoleAssignment
from tests.conftest import USES_WHAT_GOES

from .conftest import SECRET_KEY, SuperadminClient, admin_client, superadmin_client


def _app(db_url: str) -> Litestar:
    return create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))


async def _roles(app: Litestar, subject_id: str) -> set[str]:
    async with app.state.session_factory() as session:
        roles = await AdminService(session).get_subject_roles(subject_id)
        return {r.name for r in roles}


async def _create(app: Litestar, email: str, role: str | None = None) -> str:
    async with app.state.session_factory() as session:
        service = AdminService(session)
        subject = await service.create_subject(email=email)
        if role:
            await service.assign_role_to_subject(subject.id, role)
        await session.commit()
        return subject.id


async def _role_permissions(app: Litestar, name: str) -> list[str]:
    async with app.state.session_factory() as session:
        role = await AdminService(session).get_role(name)
        return role.get_permissions_list()


def test_admin_cannot_grant_superuser(db_url: str) -> None:
    app = _app(db_url)
    admin = admin_client(app)
    with admin as client, client.portal() as portal:
        client.post(
            f"/users/{admin.subject_id}/roles/add", data={"role_name": SUPERUSER_ROLE}
        )
        roles = portal.call(_roles, app, admin.subject_id)
    assert SUPERUSER_ROLE not in roles


def test_superadmin_can_grant_superuser(db_url: str) -> None:
    app = _app(db_url)
    with superadmin_client(app) as client, client.portal() as portal:
        other = portal.call(_create, app, "other@example.com")
        client.post(f"/users/{other}/roles/add", data={"role_name": SUPERUSER_ROLE})
        roles = portal.call(_roles, app, other)
    assert SUPERUSER_ROLE in roles


@pytest.mark.parametrize("action", ["delete", "deactivate", "revoke-sessions"])
def test_admin_cannot_act_on_a_superadmin(action: str, db_url: str) -> None:
    app = _app(db_url)

    async def is_active(subject_id: str) -> bool | None:
        async with app.state.session_factory() as session:
            repo = AdminService(session).subject_repo
            if not await repo.exists(id=subject_id):
                return None
            return (await repo.get_one_by(id=subject_id)).is_active

    with admin_client(app) as client, client.portal() as portal:
        boss = portal.call(_create, app, "boss@example.com", SUPERUSER_ROLE)
        response = client.post(f"/users/{boss}/{action}", follow_redirects=False)
        assert response.status_code == 403
        assert portal.call(is_active, boss) is True


def test_admin_cannot_edit_role_permissions(db_url: str) -> None:
    app = _app(db_url)
    with admin_client(app) as client, client.portal() as portal:
        response = client.post(
            "/permissions/toggle", data={"role": "user", "permission": "*"}
        )
        assert response.status_code == 403
        assert "*" not in portal.call(_role_permissions, app, "user")


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("/roles/create", {"name": "boss", "permissions": "*"}),
        ("/roles/user/delete", {}),
        ("/permissions/role-builder", {"name": "boss", "permissions": "*"}),
    ],
)
def test_admin_cannot_define_roles(
    path: str, data: dict[str, str], db_url: str
) -> None:
    with admin_client(_app(db_url)) as client:
        assert client.post(path, data=data, follow_redirects=False).status_code == 403


def test_admin_cannot_update_users_by_import(db_url: str) -> None:
    csv = b"email,is_active\nboss@example.com,false\n"
    with admin_client(_app(db_url)) as client:
        response = client.post(
            "/users/import",
            files={"csv_file": ("u.csv", csv, "text/csv")},
            data={"action": "apply", "update_existing": "on"},
        )
    assert response.status_code == 403


_SUPERUSER_ROW = (
    "email,hashed_password,roles\n"
    f'boss@example.com,"{Argon2Hasher().hash("chosen")}",{SUPERUSER_ROLE}\n'
).encode()


async def _grants(app: Litestar, email: str) -> dict[str, str | None]:
    """The roles of the subject with `email`, and who granted each."""
    async with app.state.session_factory() as session:
        service = AdminService(session)
        if not await service.subject_repo.exists(email=email):
            return {}
        subject = await service.subject_repo.get_one_by(email=email)
        assignments = await service.role_assignment_repo.get_many_by(
            subject_id=subject.id
        )
        roles = {r.id: r.name for r in await service.list_roles()}
        return {roles[a.role_id]: a.granted_by for a in assignments}


@pytest.mark.parametrize("action", ["dry_run", "apply"])
def test_admin_cannot_import_a_superadmin(action: str, db_url: str) -> None:
    app = _app(db_url)
    with admin_client(app) as client, client.portal() as portal:
        response = client.post(
            "/users/import",
            files={"csv_file": ("u.csv", _SUPERUSER_ROW, "text/csv")},
            data={"action": action},
        )
        grants = portal.call(_grants, app, "boss@example.com")
    assert response.status_code == 403
    assert grants == {}


def test_superadmin_can_import_a_superadmin(db_url: str) -> None:
    app = _app(db_url)
    holder = superadmin_client(app)
    with holder as client, client.portal() as portal:
        client.post(
            "/users/import",
            files={"csv_file": ("u.csv", _SUPERUSER_ROW, "text/csv")},
            data={"action": "apply"},
        )
        grants = portal.call(_grants, app, "boss@example.com")
    assert grants == {SUPERUSER_ROLE: holder.subject_id}


def test_superadmin_keeps_full_access(db_url: str) -> None:
    app = _app(db_url)
    with superadmin_client(app) as client:
        response = client.post(
            "/permissions/toggle", data={"role": "user", "permission": "doc:read"}
        )
    assert response.status_code == 200


def test_admin_still_manages_ordinary_users(db_url: str) -> None:
    app = _app(db_url)
    with admin_client(app) as client, client.portal() as portal:
        user = portal.call(_create, app, "u@example.com")
        response = client.post(f"/users/{user}/deactivate", follow_redirects=False)
        assert response.status_code == 303


__all__ = ["SuperadminClient"]


@USES_WHAT_GOES
def test_a_role_held_on_a_team_is_still_granted_globally(db_url: str) -> None:
    """A team-scoped grant counted as "already assigned": nothing was saved,
    and the console reported success."""
    app = _app(db_url)

    async def on_a_team(subject_id: str) -> None:
        async with app.state.session_factory() as session:
            await AdminService(session).role_service.assign_role(
                subject_id, "admin", scope_type=ScopeType.TEAM, scope_id="t1"
            )
            await session.commit()

    with superadmin_client(app) as client, client.portal() as portal:
        user = portal.call(_create, app, "user@example.com")
        portal.call(on_a_team, user)
        assert "admin" not in portal.call(_roles, app, user)  # a team's only
        client.post(f"/users/{user}/roles/add", data={"role_name": "admin"})
        roles = portal.call(_roles, app, user)
    assert "admin" in roles


async def _billing_role(app: Litestar) -> None:
    async with app.state.session_factory() as session:
        await AdminService(session).create_role("billing", ["billing:*"])
        await session.commit()


def test_admin_cannot_remove_a_role_they_could_not_grant(db_url: str) -> None:
    app = _app(db_url)
    with admin_client(app) as client, client.portal() as portal:
        portal.call(_billing_role, app)
        user = portal.call(_create, app, "user@example.com", "billing")
        response = client.post(
            f"/users/{user}/roles/billing/remove", follow_redirects=False
        )
        roles = portal.call(_roles, app, user)
    assert response.status_code == 403
    assert "billing" in roles


def test_admin_cannot_join_a_group_whose_roles_they_could_not_grant(
    db_url: str,
) -> None:
    app = _app(db_url)

    async def superuser_group() -> str:
        async with app.state.session_factory() as session:
            service = AdminService(session)
            group = await service.create_group("bosses")
            # Stored before 0.14, which didn't refuse it.
            superuser = await service.get_role(SUPERUSER_ROLE)
            service.session.add(
                GroupRoleAssignment(
                    id=generate_id(), group_id=group.id, role_id=superuser.id
                )
            )
            await session.commit()
            return group.id

    async def members(group_id: str) -> list[str]:
        async with app.state.session_factory() as session:
            found = await AdminService(session).get_group_members(group_id)
            return [subject.id for subject, _ in found]

    admin = admin_client(app)
    with admin as client, client.portal() as portal:
        group = portal.call(superuser_group)
        response = client.post(
            f"/groups/{group}/members/add",
            data={"subject_id": admin.subject_id},
            follow_redirects=False,
        )
        joined = portal.call(members, group)
    assert response.status_code == 403
    assert joined == []


def test_a_plain_admin_sees_no_control_it_cannot_use(db_url: str) -> None:
    """The matrix's checkboxes flipped, were refused, and stayed flipped."""
    app = _app(db_url)
    with admin_client(app) as client, client.portal() as portal:
        portal.call(_billing_role, app)
        matrix = client.get("/permissions")
        roles = client.get("/roles")
    assert (matrix.status_code, roles.status_code) == (200, 200)
    assert 'hx-post="permissions/toggle"' not in matrix.text
    assert "permissions/role-builder" not in matrix.text
    assert 'href="roles/create"' not in roles.text


def test_a_superadmin_keeps_the_controls(db_url: str) -> None:
    app = _app(db_url)
    with superadmin_client(app) as client, client.portal() as portal:
        portal.call(_billing_role, app)
        matrix = client.get("/permissions")
    assert 'hx-post="permissions/toggle"' in matrix.text
