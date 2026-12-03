"""Organizations in the console: people, owners, and what goes with them."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

import pytest
from litestar import Litestar
from litestar.testing import TestClient

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.services import AdminService
from neozen.core.authz import OWNER_ROLE, Scope, organization, resource
from neozen.core.organizations import APPLICATION

from .conftest import SECRET_KEY, admin_client, superadmin_client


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


def test_no_box_that_nothing_reads(app: Litestar) -> None:
    """Saving the form leaves `is_active` as the application put it."""

    async def agency(service: AdminService) -> str:
        created = await service.create_organization(name="Agency", slug="agency")
        created.is_active = False
        return created.id

    async def is_active(service: AdminService) -> bool:
        return (await service.get_organization(agency_id)).is_active

    with superadmin_client(app) as client:
        agency_id = _run(client, app, agency)
        for page in ("/organizations", f"/organizations/{agency_id}"):
            assert "Inactive" not in client.get(page).text
        client.post(f"/organizations/{agency_id}/update", data={"name": "Renamed"})
        assert _run(client, app, is_active) is False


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
    assert "A group can&#39;t hold the role" in to_group.text


async def _owners(service: AdminService, agency: str) -> frozenset[str]:
    return await service.organization_service.owners(agency)


async def _members(service: AdminService, agency: str) -> set[str]:
    return {m.subject_id for m in await service.organization_service.members(agency)}


def test_the_page_shows_who_is_who(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, _, _ = _run(client, app, _agency)

        async def more(service: AdminService) -> None:
            eve = await service.create_subject(email="eve@example.com")
            await service.organization_service.add_member(
                agency, eve.id, actor_id=APPLICATION, roles=["viewer"]
            )
            # Another organization's people aren't this one's.
            zoe = await service.create_subject(email="zoe@example.com")
            await service.organization_service.create("Other", "other", owner_id=zoe.id)

        _run(client, app, more)
        page = client.get(f"/organizations/{agency}").text

    members, guests = page.split("<!-- Members -->")[1].split("<!-- Guests -->")
    guests = guests.split("<!-- Groups")[0]
    listed = members.split("</form>", 1)[1]
    assert "ann@example.com" in listed
    assert "eve@example.com" in listed
    assert "bob@example.com" not in listed
    assert listed.count(">Owner<") == 1
    assert listed.count("viewer") == 1
    assert "bob@example.com" in guests
    assert "viewer" in guests
    assert "zoe@example.com" not in listed + guests
    assert "no active owner" not in page


def test_members_come_and_go(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        # Their email, as the page can't list every account.
        client.post(
            f"/organizations/{agency}/members/add", data={"email": "Bob@example.com "}
        )
        assert _run(client, app, lambda s: _members(s, agency)) == {ann, bob}

        client.post(f"/organizations/{agency}/members/{bob}/remove")
        assert _run(client, app, lambda s: _members(s, agency)) == {ann}
        # His role in it went too.
        assert _run(client, app, lambda s: _roles_held(s, bob)) == [0]

        unknown = client.post(
            f"/organizations/{agency}/members/add",
            data={"email": "nobody@example.com"},
        )
        assert "not found" in unknown.text
        nobody = client.post(f"/organizations/{agency}/members/add", data={})
        assert "An email is required" in nobody.text

        async def audited(service: AdminService) -> list[str]:
            logs = await service.list_audit_logs(subject_id=bob)
            return [log.action for log in logs]

        assert len(_run(client, app, audited)) == 2


def test_an_owner_is_appointed_where_there_is_none(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        async def disable(service: AdminService) -> None:
            await service.update_subject(ann, is_active=False)

        assert "No active owner" not in client.get("/organizations").text
        _run(client, app, disable)
        assert "No active owner" in client.get("/organizations").text
        assert "has no active owner" in client.get(f"/organizations/{agency}").text

        client.post(f"/organizations/{agency}/owners/{bob}/add")

        assert _run(client, app, lambda s: _owners(s, agency)) == {ann, bob}
        assert "No active owner" not in client.get("/organizations").text
        client.post(f"/organizations/{agency}/owners/{ann}/remove")
        assert _run(client, app, lambda s: _owners(s, agency)) == {bob}


def test_the_last_owner_stays(app: Litestar) -> None:
    with superadmin_client(app) as client:
        agency, ann, _ = _run(client, app, _agency)

        answers = [
            client.post(f"/organizations/{agency}/owners/{ann}/remove"),
            client.post(f"/organizations/{agency}/members/{ann}/remove"),
        ]

        assert _run(client, app, lambda s: _owners(s, agency)) == {ann}
    assert all("last active owner" in answer.text for answer in answers)


@pytest.mark.parametrize("action", ["owners/{bob}/add", "owners/{ann}/remove"])
def test_a_plain_admin_doesnt_make_or_unmake_owners(app: Litestar, action: str) -> None:
    """An owner holds more than they do."""
    with admin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)
        path = action.format(ann=ann, bob=bob)
        response = client.post(f"/organizations/{agency}/{path}")
        assert _run(client, app, lambda s: _owners(s, agency)) == {ann}
    assert response.status_code == 403


def test_a_plain_admin_takes_no_role_they_couldnt_give(app: Litestar) -> None:
    with admin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        async def another_owner(service: AdminService) -> None:
            await service.organization_service.add_owner(
                agency, bob, actor_id=APPLICATION
            )

        _run(client, app, another_owner)
        removing = client.post(f"/organizations/{agency}/members/{bob}/remove")
        deleting = client.post(f"/organizations/{agency}/delete")

        assert _run(client, app, lambda s: _members(s, agency)) == {ann, bob}
    assert (removing.status_code, deleting.status_code) == (403, 403)


def test_nor_on_its_resources(db_url: str) -> None:
    app = create_admin_app(
        AdminConfig(db_url=db_url, secret_key=SECRET_KEY, resources_in=_projects_of)
    )
    with admin_client(app) as client:
        _, _, bob = _run(client, app, _agency)

        async def an_editor(service: AdminService) -> str:
            created = await service.create_organization(name="Other", slug="other")
            await service.organization_service.add_member(
                created.id, bob, actor_id=APPLICATION
            )
            await service.role_service.create_role("editor", ["project:write"])
            await service.role_service.assign_role(
                bob, "editor", scope=resource("project", "1")
            )
            return created.id

        other = _run(client, app, an_editor)
        removing = client.post(f"/organizations/{other}/members/{bob}/remove")
        deleting = client.post(f"/organizations/{other}/delete")

        assert (removing.status_code, deleting.status_code) == (403, 403)
        assert _run(client, app, lambda s: _roles_held(s, bob)) == [2]


def test_a_plain_admin_adds_and_removes_who_holds_nothing(app: Litestar) -> None:
    with admin_client(app) as client:
        agency, ann, _ = _run(client, app, _agency)

        async def eve(service: AdminService) -> str:
            return (await service.create_subject(email="eve@example.com")).id

        eve_id = _run(client, app, eve)
        client.post(
            f"/organizations/{agency}/members/add", data={"email": "eve@example.com"}
        )
        assert _run(client, app, lambda s: _members(s, agency)) == {ann, eve_id}
        client.post(f"/organizations/{agency}/members/{eve_id}/remove")
        assert _run(client, app, lambda s: _members(s, agency)) == {ann}


async def _projects_of(_: str, held: Collection[Scope]) -> Collection[Scope]:
    return [scope for scope in held if scope.resource_type == "project"]


@pytest.mark.parametrize("told", [True, False])
def test_an_application_tells_its_console_which_resources(
    db_url: str, told: bool
) -> None:
    config = AdminConfig(db_url=db_url, secret_key=SECRET_KEY)
    if told:
        config.resources_in = _projects_of
    app = create_admin_app(config)
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        async def on_resources(service: AdminService) -> None:
            await service.organization_service.add_member(
                agency, bob, actor_id=APPLICATION
            )
            for kind in ("project", "document"):
                await service.role_service.assign_role(
                    bob, "viewer", scope=resource(kind, "1")
                )

        _run(client, app, on_resources)
        answer = client.post(f"/organizations/{agency}/members/{bob}/remove")

        members = _run(client, app, lambda s: _members(s, agency))
        held = _run(client, app, lambda s: _roles_held(s, bob))
    if told:
        assert (members, held) == ({ann}, [1])  # the document's
    else:
        assert (members, held) == ({ann, bob}, [3])
        assert "only the application knows" in answer.text


def test_a_group_offers_whom_it_can_take(app: Litestar) -> None:
    """Its organization's members, but those in it already; anyone, for a group
    of no organization."""
    with superadmin_client(app) as client:
        agency, ann, bob = _run(client, app, _agency)

        async def groups(service: AdminService) -> tuple[str, str, str]:
            eve = await service.create_subject(email="eve@example.com")
            await service.organization_service.add_member(
                agency, eve.id, actor_id=APPLICATION
            )
            ours = await service.create_group("Juniors", organization_id=agency)
            await service.add_group_member(ours.id, ann)
            anyones = await service.create_group("Everyone")
            return ours.id, anyones.id, eve.id

        ours, anyones, eve = _run(client, app, groups)
        offered = {
            group: client.get(f"/groups/{group}").text.split('id="subject_id"')[1]
            for group in (ours, anyones)
        }

    def options(page: str) -> set[str]:
        return {who for who in (ann, bob, eve) if f'value="{who}"' in page}

    assert options(offered[ours]) == {eve}  # Ann is in it, Bob a guest
    assert options(offered[anyones]) == {ann, bob, eve}
