"""The console shows a directory's group, and leaves it to the directory."""

from __future__ import annotations

from typing import Any

import pytest
from litestar import Litestar
from litestar.testing import TestClient

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.services import AdminService
from neozen.core.groups import GroupService, ManagedGroupError

from .conftest import SECRET_KEY, superadmin_client


@pytest.fixture
def app(db_url: str) -> Litestar:
    return create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))


async def _with_service(app: Litestar, work: Any) -> Any:
    async with app.state.session_factory() as session:
        result = await work(AdminService(session))
        await session.commit()
        return result


def _run(client: TestClient, app: Litestar, work: Any) -> Any:
    with client.portal() as portal:
        return portal.call(_with_service, app, work)


async def _kept(service: AdminService) -> tuple[str, str, str]:
    """A group of the directory's with a member, and someone who isn't one."""
    ann = await service.create_subject(email="ann@example.com")
    eve = await service.create_subject(email="eve@example.com")
    groups = GroupService(service.group_repo, service.group_membership_repo)
    group = await groups.create_group("Sales", managed_by="hr-directory")
    await groups.set_members(group.id, [ann.id], managed_by="hr-directory")
    return group.id, ann.id, eve.id


def test_the_pages_name_the_keeper_and_have_no_form(app: Litestar) -> None:
    with superadmin_client(app) as client:
        group_id, _, _ = _run(client, app, _kept)
        listed = client.get("/groups").text
        members = client.get(f"/groups/{group_id}").text
        roles = client.get(f"/groups/{group_id}?tab=roles").text

    assert "Kept by hr-directory" in listed
    assert f"groups/{group_id}/delete" not in listed
    for page in (members, roles):
        assert "kept by <strong>hr-directory</strong>" in page
        assert f"groups/{group_id}/delete" not in page
    assert f'action="groups/{group_id}/' not in members
    assert "ann@example.com" in members
    # Its roles are the administrators'.
    assert f'action="groups/{group_id}/roles/add"' in roles


def test_a_request_sent_anyway_is_refused_with_the_reason(app: Litestar) -> None:
    with superadmin_client(app) as client:
        group_id, ann, eve = _run(client, app, _kept)
        answers = [
            client.post(f"/groups/{group_id}/{action}", data=data)
            for action, data in [
                ("members/add", {"subject_id": eve, "role": "member"}),
                # Already a member: the role would change.
                ("members/add", {"subject_id": ann, "role": "owner"}),
                (f"members/{ann}/remove", {}),
                ("delete", {}),
            ]
        ]

        async def state(service: AdminService) -> Any:
            members = await service.get_group_members(group_id)
            return (
                [(subject.id, role) for subject, role in members],
                await service.get_group_roles(group_id),
            )

        assert _run(client, app, state) == ([(ann, "member")], [])
    for answer in answers:
        assert "is kept by hr-directory" in answer.text


def test_its_name_isnt_the_consoles_to_change(app: Litestar) -> None:
    with superadmin_client(app) as client:

        async def rename(service: AdminService) -> None:
            group_id, _, _ = await _kept(service)
            with pytest.raises(ManagedGroupError):
                await service.update_group(group_id, name="Ours")

        _run(client, app, rename)


def test_administrators_groups_are_as_before(app: Litestar) -> None:
    with superadmin_client(app) as client:

        async def setup(service: AdminService) -> tuple[str, str]:
            group = await service.create_group(name="Ours")
            ann = await service.create_subject(email="ann@example.com")
            return group.id, ann.id

        group_id, ann = _run(client, app, setup)
        page = client.get(f"/groups/{group_id}").text
        client.post(
            f"/groups/{group_id}/members/add",
            data={"subject_id": ann, "role": "admin"},
        )

        async def members(service: AdminService) -> list[str]:
            return [role for _, role in await service.get_group_members(group_id)]

        assert _run(client, app, members) == ["admin"]
        client.post(f"/groups/{group_id}/delete")

        async def left(service: AdminService) -> list[Any]:
            return list(await service.list_groups())

        assert _run(client, app, left) == []
    assert f'action="groups/{group_id}/members/add"' in page
    assert "Kept by" not in page
