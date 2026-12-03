"""The console's pages show the roles of groups as the checks count them."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from litestar import Litestar
from litestar.testing import TestClient

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.services import AdminService
from neozen.core.authz.models import MANAGE_GROUP, ScopeType, group_scope
from neozen.core.groups import GroupService
from neozen.core.organizations import APPLICATION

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


async def _writers(service: AdminService) -> tuple[str, str]:
    """Bob, in a group with three roles: in force, expired, in an organization,
    and someone in charge of it."""
    for role in ("editor", "reviewer", "agent"):
        await service.create_role(role, ["doc:write"])
    await service.create_role("keeper", [MANAGE_GROUP])
    bob = await service.create_subject(email="bob@x.org")
    keeper = await service.create_subject(email="keeper@x.org")
    groups = GroupService(service.group_repo, service.group_membership_repo)
    group = await groups.create_group("writers")
    await groups.add_member(group.id, bob.id, actor_id=APPLICATION)
    await service.role_service.assign_role(
        keeper.id, "keeper", scope=group_scope(group.id)
    )
    for role in ("editor", "reviewer", "agent"):
        await service.assign_role_to_group(group.id, role)
    for given, role in await service.get_group_role_assignments(group.id):
        if role.name == "reviewer":  # as the migration left it
            given.expires_at = datetime.now(UTC) - timedelta(days=1)
        elif role.name == "agent":
            given.scope_type, given.scope_id = ScopeType.ORGANIZATION, "agency"
    return group.id, bob.id


def test_the_user_page_lists_what_groups_give(app: Litestar) -> None:
    with superadmin_client(app) as client:
        _, bob = _run(client, app, _writers)
        page = client.get(f"/users/{bob}?tab=roles").text

    assert "Through groups" in page
    through = page.split("Through groups", 1)[1]
    assert "editor" in through
    assert "reviewer" not in through  # expired
    assert "agent" not in through  # in an organization, not everywhere


def test_the_group_page_says_where_until_when_and_who_adds(app: Litestar) -> None:
    with superadmin_client(app) as client:
        group, _ = _run(client, app, _writers)
        page = client.get(f"/groups/{group}?tab=roles").text

    assert "Expired: add it again to renew" in page
    assert "Everywhere" in page
    assert "organization agency" in page
    # Who holds group:manage on it adds whom they like, and the newcomer
    # holds the roles.
    assert "<strong>keeper@x.org</strong>" in page
    # An expired role is offered again, to renew it; one in force isn't.
    form = page.split('name="role_name"', 1)[1].split("</select>", 1)[0]
    assert '<option value="reviewer">' in form
    assert '<option value="editor">' not in form


def test_a_group_is_made_in_an_organization(app: Litestar) -> None:
    """And its name is taken once there."""

    async def agency(service: AdminService) -> str:
        return (await service.create_organization("Agency", "agency")).id

    with superadmin_client(app) as client:
        org = _run(client, app, agency)
        form = client.get("/groups/create").text
        data = {"name": "Juniors", "organization_id": org}
        made = client.post("/groups/create", data=data)
        again = client.post("/groups/create", data=data)

    assert f'<option value="{org}">Agency</option>' in form
    assert f'href="organizations/{org}"' in made.text
    assert "already exists" in again.text
