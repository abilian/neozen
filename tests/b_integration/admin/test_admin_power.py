"""Who may use the console, and what a plain admin can't do."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict

import pytest
from litestar import Litestar
from litestar.testing import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.auth import SUPERUSER_ROLE, admin_for_subject
from neozen.admin.bulk import import_subjects_from_csv
from neozen.admin.services import AdminService
from neozen.core.authz.models import ScopeType
from neozen.core.utils import generate_id
from neozen.storage.sqlalchemy.models import GroupRoleAssignment, Session
from neozen.storage.sqlalchemy.superadmins import LastSuperadminError
from tests.concurrency import at_once
from tests.conftest import USES_WHAT_GOES

from .conftest import SECRET_KEY, admin_client, superadmin_client


@pytest.fixture
def app(db_url: str) -> Litestar:
    return create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))


class TestWhoGetsIn:
    @pytest.mark.parametrize(
        "assignment",
        [
            {"expires_at": datetime.now(UTC) - timedelta(days=1)},
            {"scope_type": "team", "scope_id": "team-a"},
        ],
        ids=["expired", "scoped"],
    )
    def test_only_live_global_roles_open_the_console(
        self, app: Litestar, assignment: dict[str, Any]
    ) -> None:
        holder = superadmin_client(app)
        with holder as client:
            assert client.get("/users", follow_redirects=False).status_code == 200

            async def narrow(service: AdminService) -> None:
                [granted] = await service.role_assignment_repo.get_many_by(
                    subject_id=holder.subject_id
                )
                await service.role_assignment_repo.update_obj(granted, **assignment)

            _run(client, app, narrow)
            response = client.get("/users", follow_redirects=False)

        assert response.status_code == 303
        assert response.headers["location"] == "/login"

    def test_ended_session_reaches_the_login_page(self, app: Litestar) -> None:
        """A deactivated admin used to bounce between /login and / forever."""
        holder = superadmin_client(app)
        with holder as client:

            async def deactivate(service: AdminService) -> None:
                subject = await service.subject_repo.get_one_by(id=holder.subject_id)
                await service.subject_repo.update_obj(subject, is_active=False)

            _run(client, app, deactivate)

            assert client.get("/users", follow_redirects=False).status_code == 303
            response = client.get("/login", follow_redirects=False)

        assert response.status_code == 200
        assert "password" in response.text


def _run(client: TestClient, app: Litestar, work: Any) -> Any:
    """Run `work` on the app's own database, from the test's thread."""
    with client.portal() as portal:
        return portal.call(_commit, app, work)


async def _commit(app: Litestar, work: Callable[[AdminService], Awaitable[Any]]) -> Any:
    async with app.state.session_factory() as session:
        result = await work(AdminService(session))
        await session.commit()
        return result


# How another superadmin's grant may fall short of opening the console.
_OTHER_SUPERADMIN: dict[str, tuple[bool, dict[str, Any]]] = {
    # case: (active, assignment)
    "live": (True, {}),
    "inactive": (False, {}),
    "expired": (True, {"expires_at": datetime.now(UTC) - timedelta(days=1)}),
    "scoped": (True, {"scope_type": ScopeType.TEAM, "scope_id": "team-a"}),
}


@USES_WHAT_GOES
@pytest.mark.anyio
@pytest.mark.parametrize("case", _OTHER_SUPERADMIN)
async def test_last_superadmin_rule_counts_who_gets_into_the_console(
    session_factory: async_sessionmaker[AsyncSession], case: str
) -> None:
    """`keep_a_superadmin` (SQL) and `admin_for_subject` must agree."""
    active, assignment = _OTHER_SUPERADMIN[case]
    async with session_factory() as session:
        service = AdminService(session)
        await service.ensure_builtin_roles()
        leaving = await service.create_subject(email="leaving@example.com")
        await service.assign_role_to_subject(leaving.id, SUPERUSER_ROLE)
        other = await service.create_subject(
            email="other@example.com", is_active=active
        )
        await service.role_service.assign_role(other.id, SUPERUSER_ROLE, **assignment)

        console = await admin_for_subject(service, other, "admin")
        try:
            await service.remove_role_from_subject(leaving.id, SUPERUSER_ROLE)
            counted = True
        except LastSuperadminError:
            counted = False

    assert counted == (console is not None and console.is_superadmin)
    assert counted == (case == "live")


@pytest.mark.anyio
async def test_two_superadmins_deactivating_each_other_leave_one(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """On SQLite both counted two before either wrote: no row locks there."""
    async with session_factory() as session:
        service = AdminService(session)
        await service.ensure_builtin_roles()
        ids = []
        for who in ("ann", "bob"):
            subject = await service.create_subject(email=f"{who}@example.com")
            await service.assign_role_to_subject(subject.id, SUPERUSER_ROLE)
            ids.append(subject.id)
        await session.commit()

    async def deactivate(subject_id: str) -> None:
        async with session_factory() as session:
            try:
                await AdminService(session).deactivate_subject(subject_id)
            except LastSuperadminError:
                return
            await session.commit()

    await at_once(lambda: deactivate(ids[0]), lambda: deactivate(ids[1]))

    async with session_factory() as session:
        active = [
            subject.id
            for subject in await AdminService(session).list_subjects()
            if subject.is_active
        ]
    assert len(active) == 1


class TestLastSuperadmin:
    @pytest.mark.parametrize(
        ("path", "flash"),
        [
            ("/users/{id}/deactivate", "last active superadmin"),
            ("/users/{id}/delete", "last active superadmin"),
            ("/users/{id}/roles/superuser/remove", "last active superadmin"),
        ],
    )
    def test_is_kept(self, app: Litestar, path: str, flash: str) -> None:
        holder = superadmin_client(app)
        with holder as client:
            response = client.post(path.format(id=holder.subject_id))

            assert flash in response.text
            assert client.get("/users", follow_redirects=False).status_code == 200

    def test_can_go_once_there_is_another(self, app: Litestar) -> None:
        holder = superadmin_client(app)
        with holder as client:

            async def appoint(service: AdminService) -> None:
                other = await service.create_subject(email="other@example.com")
                await service.assign_role_to_subject(other.id, "superuser")

            _run(client, app, appoint)
            client.post(f"/users/{holder.subject_id}/roles/superuser/remove")

            response = client.get("/users", follow_redirects=False)

        assert response.status_code == 303

    def test_an_inactive_one_does_not_count(self, app: Litestar) -> None:
        holder = superadmin_client(app)
        with holder as client:

            async def appoint(service: AdminService) -> None:
                other = await service.create_subject(
                    email="other@example.com", is_active=False
                )
                await service.assign_role_to_subject(other.id, "superuser")

            _run(client, app, appoint)
            response = client.post(f"/users/{holder.subject_id}/deactivate")

        assert "last active superadmin" in response.text

    def test_import_cannot_deactivate_them(self, app: Litestar) -> None:
        holder = superadmin_client(app)
        with holder as client:

            async def run(service: AdminService) -> Any:
                return await import_subjects_from_csv(
                    service,
                    "email,is_active\nadmin@example.com,false\n",
                    update_existing=True,
                )

            result = _run(client, app, run)

            assert result.failed == 1
            assert client.get("/users", follow_redirects=False).status_code == 200


class TestPlainAdmin:
    def _superuser_with_session(self, app: Litestar, client: TestClient) -> str:
        async def run(service: AdminService) -> str:
            boss = await service.create_subject(email="boss@example.com")
            await service.assign_role_to_subject(boss.id, "superuser")
            now = datetime.now(UTC)
            session = Session(
                token_hash="boss-session",
                subject_id=boss.id,
                created_at=now,
                expires_at=now + timedelta(days=1),
                last_activity_at=now,
            )
            service.session.add(session)
            return session.token_hash

        return _run(client, app, run)

    def test_cannot_revoke_a_superadmins_session(self, app: Litestar) -> None:
        with admin_client(app) as client:
            token_hash = self._superuser_with_session(app, client)

            response = client.post(f"/sessions/{token_hash}/revoke")

            async def still_live(service: AdminService) -> bool:
                session = await service.session_repo.get_one_by(token_hash=token_hash)
                return session.revoked_at is None

            assert _run(client, app, still_live)
        assert response.status_code == 403

    def _custom_role(self, app: Litestar, client: TestClient, permissions: str) -> None:
        async def run(service: AdminService) -> None:
            await service.create_role("custom", permissions=permissions.split())

        _run(client, app, run)

    def test_cannot_grant_a_role_stronger_than_their_own(self, app: Litestar) -> None:
        holder = admin_client(app)
        with holder as client:
            self._custom_role(app, client, "*:*")

            response = client.post(
                f"/users/{holder.subject_id}/roles/add", data={"role_name": "custom"}
            )
        assert response.status_code == 403

    def test_can_grant_what_they_hold(self, app: Litestar) -> None:
        holder = admin_client(app)
        with holder as client:
            self._custom_role(app, client, "user:read")

            response = client.post(
                f"/users/{holder.subject_id}/roles/add", data={"role_name": "custom"}
            )
        assert "assigned successfully" in response.text

    def test_what_they_hold_until_a_date_is_theirs_to_take_not_to_grant(
        self, app: Litestar
    ) -> None:
        """They could make it permanent for themselves."""
        holder = admin_client(app)
        with holder as client:
            self._custom_role(app, client, "user:read")

            async def until_friday(service: AdminService) -> str:
                await service.role_service.assign_role(
                    holder.subject_id,
                    "admin",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
                bob = await service.create_subject(email="bob@example.com")
                await service.assign_role_to_subject(bob.id, "custom")
                group = await service.create_group(name="g")
                await service.assign_role_to_group(group.id, "custom")
                await service.add_group_member(group.id, bob.id)
                return f"{bob.id} {group.id}"

            bob, group = _run(client, app, until_friday).split()
            me = holder.subject_id
            given = [
                client.post(f"/users/{me}/roles/add", data={"role_name": "admin"}),
                client.post(f"/users/{me}/roles/add", data={"role_name": "custom"}),
                client.post(f"/groups/{group}/members/add", data={"subject_id": me}),
                client.post(f"/groups/{group}/roles/add", data={"role_name": "custom"}),
            ]
            taken = [
                client.post(f"/users/{bob}/roles/custom/remove"),
                client.post(f"/groups/{group}/members/{bob}/remove"),
                client.post(f"/groups/{group}/roles/custom/remove"),
            ]
        assert [answer.status_code for answer in given] == [403] * 4
        assert all("removed" in answer.text for answer in taken)

    def test_cannot_touch_a_superuser_in_all_but_name(self, app: Litestar) -> None:
        with admin_client(app) as client:
            self._custom_role(app, client, "*:*")

            async def boss(service: AdminService) -> str:
                subject = await service.create_subject(email="boss@example.com")
                await service.assign_role_to_subject(subject.id, "custom")
                return subject.id

            response = client.post(f"/users/{_run(client, app, boss)}/deactivate")
        assert response.status_code == 403

    @pytest.mark.parametrize("role", ["superuser", "custom"])
    def test_cannot_attach_a_stronger_role_to_a_group(
        self, app: Litestar, role: str
    ) -> None:
        with admin_client(app) as client:
            self._custom_role(app, client, "*:*")

            async def group(service: AdminService) -> str:
                return (await service.create_group(name="g")).id

            group_id = _run(client, app, group)
            response = client.post(
                f"/groups/{group_id}/roles/add", data={"role_name": role}
            )
        assert response.status_code == 403


class TestGroupsUnderAPlainAdmin:
    def _group_holding_superuser(self, app: Litestar, client: TestClient) -> str:
        async def group(service: AdminService) -> str:
            await service.ensure_builtin_roles()
            created = await service.create_group(name="root")
            # Stored before 0.14, which didn't refuse it.
            superuser = await service.get_role("superuser")
            service.session.add(
                GroupRoleAssignment(
                    id=generate_id(), group_id=created.id, role_id=superuser.id
                )
            )
            return created.id

        return _run(client, app, group)

    @pytest.mark.parametrize("action", ["roles/superuser/remove", "delete"])
    def test_cannot_strip_or_delete_a_role_they_couldnt_grant(
        self, app: Litestar, action: str
    ) -> None:
        """Only adding a group role was checked."""
        with admin_client(app) as client:
            group_id = self._group_holding_superuser(app, client)
            response = client.post(f"/groups/{group_id}/{action}")
        assert response.status_code == 403

    def test_a_membership_role_is_one_groups_know(self, app: Litestar) -> None:
        with superadmin_client(app) as client:

            async def setup(service: AdminService) -> tuple[str, str]:
                group = await service.create_group(name="g")
                subject = await service.create_subject(email="m@example.com")
                return group.id, subject.id

            group_id, subject_id = _run(client, app, setup)
            response = client.post(
                f"/groups/{group_id}/members/add",
                data={"subject_id": subject_id, "role": "emperor"},
            )

            async def members(service: AdminService) -> list[str]:
                return [role for _, role in await service.get_group_members(group_id)]

            assert _run(client, app, members) == []
        assert "emperor" in response.text


class _Flags(TypedDict, total=False):
    is_active: bool
    is_verified: bool


class TestImportKeepsWhatTheFileDoesNotSay:
    @pytest.mark.parametrize("flags", [{"is_active": False}, {"is_verified": True}])
    def test_absent_columns_change_nothing(self, app: Litestar, flags: _Flags) -> None:
        with superadmin_client(app) as client:

            async def run(service: AdminService) -> Any:
                alice = await service.create_subject(email="alice@example.com", **flags)
                await import_subjects_from_csv(
                    service,
                    "email,username\nalice@example.com,alice2\n",
                    update_existing=True,
                )
                return await service.get_subject(alice.id)

            alice = _run(client, app, run)

        assert alice.username == "alice2"
        for name, value in flags.items():
            assert getattr(alice, name) is value
