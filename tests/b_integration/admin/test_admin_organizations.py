"""The console deletes an organization with what was given in it."""

from __future__ import annotations

from typing import Any

import pytest
from litestar import Litestar
from litestar.testing import TestClient

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.services import AdminService
from neozen.core.authz import OWNER_ROLE, organization, resource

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


async def _agency(service: AdminService) -> tuple[str, str, str]:
    """Ann's organization, where Bob, who isn't a member, holds a role."""
    ann = await service.create_subject(email="ann@example.com")
    bob = await service.create_subject(email="bob@example.com")
    agency = await service.organization_service.create(
        "Agency", "agency", owner_id=ann.id
    )
    await service.role_service.create_role("viewer", ["project:read"])
    await service.role_service.assign_role(
        bob.id, "viewer", scope=organization(agency.id)
    )
    return agency.id, ann.id, bob.id


async def _roles_held(service: AdminService, *subjects: str) -> list[int]:
    return [
        len(await service.role_service.get_subject_role_assignments(s))
        for s in subjects
    ]


def test_every_role_in_it_goes(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        client.post(f"/organizations/{agency}/delete")

        assert _run(client, app, lambda s: _roles_held(s, ann, bob)) == [0, 0]
        assert _run(client, app, lambda s: s.list_organizations()) == []


def test_not_while_a_member_holds_roles_on_resources(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        async def on_a_project(service: AdminService) -> None:
            await service.role_service.assign_role(
                ann, "viewer", scope=resource("project", "p1")
            )

        _run(client, app, on_a_project)
        refused = client.post(f"/organizations/{agency}/delete")

        assert "only the application knows" in refused.text
        assert _run(client, app, lambda s: _roles_held(s, ann, bob)) == [2, 1]


def test_ownership_isnt_given_as_a_role(app: Litestar) -> None:
    with superadmin_client(app) as client:
        _, _, bob = _run(client, app, _agency)

        async def group(service: AdminService) -> str:
            return (await service.create_group(name="g")).id

        group_id = _run(client, app, group)
        to_bob = client.post(f"/users/{bob}/roles/add", data={"role_name": OWNER_ROLE})
        to_group = client.post(
            f"/groups/{group_id}/roles/add", data={"role_name": OWNER_ROLE}
        )

        async def roles_of_group(service: AdminService) -> list[Any]:
            return await service.get_group_roles(group_id)

        assert _run(client, app, lambda s: _roles_held(s, bob)) == [1]
        assert _run(client, app, roles_of_group) == []
    assert "Cannot assign system role" in to_bob.text
    assert "Cannot assign system role" in to_group.text
