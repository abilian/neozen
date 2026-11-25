"""Organizations: members, owners, roles in them, and leaving."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, cast

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.authz import (
    OWNER_ROLE,
    PermissionDenied,
    PolicyResult,
    RoleAlreadyExists,
    RoleAssignmentNotFound,
    RoleNotFound,
    Scope,
    ScopeType,
    SystemRoleError,
    organization,
    resource,
)
from neozen.core.organizations import (
    APPLICATION,
    Actor,
    Invited,
    LastOwnerError,
    NotAMemberError,
    OrganizationExistsError,
    OrganizationNotFoundError,
    OrganizationService,
    ResourcesUnknownError,
    no_resources,
    resources_unknown,
)
from neozen.core.utils import ensure_utc
from neozen.storage.sqlalchemy import organization_service
from neozen.storage.sqlalchemy.models import (
    Organization,
    OrganizationMembership,
    RoleAssignment,
    Subject,
)
from tests.concurrency import at_once

from .conftest import P1, P2, X1, Application, Sessions, members_of, roles_held

pytestmark = pytest.mark.anyio


class TestCreating:
    async def test_the_creator_owns_and_belongs(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        [membership] = [
            m for m in await service.members(agency) if m.subject_id == "ann"
        ]
        assert membership.joined_at is not None
        assert await service.owners(agency) == {"ann"}
        assert [o.id for o in await service.organizations_of("ann")] == [agency]
        # What the application adds for owners counts.
        for permission in ("organization:delete", "member:invite", "project:write"):
            assert await service.authorization.has_permission(
                "ann", permission, scopes=[organization(agency)]
            )
        assert not await service.authorization.has_permission("ann", "project:write")

    async def test_one_person_in_several(
        self, service: OrganizationService[Any, Any], agency: str, ids: dict[str, str]
    ) -> None:
        await service.add_member(ids["other"], "bob", actor_id="eve")

        organizations = await service.organizations_of("bob")

        assert {o.id for o in organizations} == {agency, ids["other"]}
        assert await service.is_member(agency, "bob")
        assert not await service.is_member(agency, "guest")

    async def test_a_slug_is_taken_once(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        with pytest.raises(OrganizationExistsError):
            await service.create("Another agency", "agency", owner_id="bob")

    async def test_the_owner_role_must_be_there(self, session: AsyncSession) -> None:
        service = organization_service(session, resources_in=no_resources)
        with pytest.raises(RoleNotFound):
            await service.create("Agency", "agency", owner_id="ann")


class TestAdding:
    async def test_who_may_invite(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        # Bob edits: he may give access to a project, not add members.
        with pytest.raises(PermissionDenied, match="member:invite"):
            await service.add_member(agency, "guest", actor_id="bob")
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        added = await service.add_member(agency, "guest", actor_id="eve")

        assert added.added_by == "eve"
        assert await members_of(service, agency) == {"ann", "bob", "eve", "guest"}

    async def test_an_owner_of_another_organization_is_nobody_here(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        for change in (
            partial(service.add_member, agency, "eve"),
            partial(service.remove_member, agency, "bob"),
            partial(service.add_owner, agency, "eve"),
            partial(service.remove_owner, agency, "ann"),
        ):
            with pytest.raises(PermissionDenied):
                await change(actor_id="eve")
        with pytest.raises(PermissionDenied):
            await service.delete(agency, actor_id="eve")

    async def test_nobody_signed_in_isnt_the_application(
        self,
        service: OrganizationService[Any, Any],
        agency: str,
        ids: dict[str, str],
        session: AsyncSession,
    ) -> None:
        """A view that forgot to ask for a user passes None."""
        nobody = cast("Any", None)
        for change in (
            partial(service.add_member, agency, "eve"),
            partial(service.remove_member, agency, "bob"),
            partial(service.add_owner, agency, "eve"),
            partial(service.remove_owner, agency, "ann"),
            partial(service.grant, P1, "eve", "viewer"),
            partial(service.grant, organization(agency), "eve", "viewer"),
            partial(service.revoke, organization(agency), "bob", "editor"),
            partial(service.delete, agency),
            partial(service.require_power_to_invite, Invited(agency, as_member=True)),
        ):
            with pytest.raises(TypeError, match="or APPLICATION"):
                await change(actor_id=nobody)

        assert await members_of(service, agency) == {"ann", "bob"}
        assert await service.owners(agency) == {"ann"}
        assert await roles_held(session, "eve") == {("organization", ids["other"])}

    async def test_the_application_is_refused_nothing(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        added = await service.add_member(
            agency, "eve", actor_id=APPLICATION, roles=["editor"]
        )
        await service.add_owner(agency, "bob", actor_id=APPLICATION)
        await service.remove_owner(agency, "ann", actor_id=APPLICATION)

        assert added.added_by is None
        assert await service.owners(agency) == {"bob"}

    async def test_nobody_gives_more_than_they_hold(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])

        with pytest.raises(PermissionDenied, match="project:write"):
            await service.add_member(agency, "guest", actor_id="eve", roles=["editor"])
        # Refused whole.
        assert "guest" not in await members_of(service, agency)
        await service.add_member(agency, "guest", actor_id="eve", roles=["viewer"])
        assert await roles_held(session, "guest") == {("organization", agency)}

    async def test_an_owner_gives_what_they_dont_hold(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.roles.create_role("accountant", ["invoice:read"])

        await service.add_member(agency, "guest", actor_id="ann", roles=["accountant"])

    @pytest.mark.parametrize("actor", ["ann", APPLICATION], ids=str)
    @pytest.mark.parametrize("role", [OWNER_ROLE, "superuser", "admin"])
    async def test_no_system_role_is_given(
        self,
        service: OrganizationService[Any, Any],
        agency: str,
        actor: Actor,
        role: str,
    ) -> None:
        for scope in (organization(agency), P1):
            with pytest.raises(SystemRoleError):
                await service.grant(
                    scope,
                    "bob",
                    role,
                    actor_id=actor,
                    within=[organization(agency)],
                )
        with pytest.raises(SystemRoleError):
            await service.add_member(agency, "guest", actor_id=actor, roles=[role])
        assert "guest" not in await members_of(service, agency)

    async def test_a_member_added_again_gets_the_roles(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        before = await service.members(agency)

        await service.add_member(agency, "bob", actor_id="ann", roles=["manager"])

        assert len(await service.members(agency)) == len(before)
        roles = await service.roles.roles_applying("bob", [organization(agency)])
        assert {r.name for r in roles} == {"editor", "manager"}

    async def test_an_unknown_organization(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        for actor in (APPLICATION, "ann"):
            with pytest.raises(OrganizationNotFoundError):
                await service.add_member("nothing", "bob", actor_id=actor)
            with pytest.raises(OrganizationNotFoundError):
                await service.grant(
                    organization("nothing"), "bob", "viewer", actor_id=actor
                )

    async def test_a_policy_that_denies_denies_here(
        self, session: AsyncSession, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        class Deny:
            def evaluate(self, *_: Any, **__: Any) -> PolicyResult:
                return PolicyResult.DENY

        strict = organization_service(
            session, resources_in=no_resources, policies=[Deny()]
        )
        await service.add_owner(agency, "bob", actor_id="ann")
        for denied in (
            strict.add_member(agency, "guest", actor_id="ann"),
            strict.add_owner(agency, "guest", actor_id="ann"),
            strict.remove_owner(agency, "bob", actor_id="ann"),
            strict.remove_member(agency, "bob", actor_id="ann"),
        ):
            with pytest.raises(PermissionDenied):
                await denied
        assert await service.owners(agency) == {"ann", "bob"}


class TestLeaving:
    """Every way for a membership to end takes the access with it."""

    @pytest.fixture
    async def access(
        self, service: OrganizationService[Any, Any], agency: str, ids: dict[str, str]
    ) -> None:
        """Bob holds roles in and on the agency's, and elsewhere."""
        await service.roles.assign_role("bob", "viewer", scope=P2)
        await service.roles.assign_role("bob", "viewer", scope=X1)
        await service.roles.assign_role(
            "bob", "viewer", scope=organization(ids["other"])
        )
        await service.roles.assign_role("bob", "viewer")
        await service.grant(
            P1, "bob", "viewer", actor_id="ann", within=[organization(agency)]
        )

    @pytest.mark.parametrize("how", ["leaves", "removed", "deleted"])
    async def test_what_goes_and_what_stays(
        self,
        service: OrganizationService[Any, Any],
        access: None,
        agency: str,
        ids: dict[str, str],
        session: AsyncSession,
        how: str,
    ) -> None:
        del access
        ends: dict[str, Callable[[], Awaitable[None]]] = {
            "leaves": partial(service.remove_member, agency, "bob", actor_id="bob"),
            "removed": partial(service.remove_member, agency, "bob", actor_id="ann"),
            "deleted": partial(service.delete, agency, actor_id="ann"),
        }
        await ends[how]()
        await session.commit()

        assert await roles_held(session, "bob") == {
            ("global", None),
            ("organization", ids["other"]),
            ("resource", "x1"),
        }
        assert not await service.is_member(agency, "bob")

    async def test_the_application_is_asked_about_what_they_hold(
        self,
        service: OrganizationService[Any, Any],
        access: None,
        agency: str,
        application: Application,
    ) -> None:
        del access
        await service.remove_member(agency, "bob", actor_id=APPLICATION)

        assert application.asked == [{P1, P2, X1}]

    async def test_it_isnt_asked_about_nothing(
        self,
        service: OrganizationService[Any, Any],
        agency: str,
        application: Application,
    ) -> None:
        application.fails = True
        await service.remove_member(agency, "bob", actor_id="bob")

        assert application.asked == []

    async def test_if_it_fails_nothing_is_half_removed(
        self,
        service: OrganizationService[Any, Any],
        access: None,
        agency: str,
        application: Application,
        session: AsyncSession,
    ) -> None:
        del access
        before = await roles_held(session, "bob")
        application.fails = True

        with pytest.raises(RuntimeError, match="down"):
            await service.remove_member(agency, "bob", actor_id="ann")
        with pytest.raises(RuntimeError, match="down"):
            await service.delete(agency, actor_id="ann")
        await session.commit()  # even by a caller that goes on

        assert await roles_held(session, "bob") == before
        assert await members_of(service, agency) == {"ann", "bob"}

    async def test_a_process_that_cant_ask_refuses(
        self,
        service: OrganizationService[Any, Any],
        access: None,
        agency: str,
        session: AsyncSession,
    ) -> None:
        del service, access
        console = organization_service(session, resources_in=resources_unknown)

        with pytest.raises(ResourcesUnknownError):
            await console.remove_member(agency, "bob", actor_id=APPLICATION)
        with pytest.raises(ResourcesUnknownError):
            await console.delete(agency, actor_id=APPLICATION)
        assert await members_of(console, agency) == {"ann", "bob"}

    async def test_without_roles_on_resources_it_needs_not_ask(
        self,
        service: OrganizationService[Any, Any],
        agency: str,
        session: AsyncSession,
    ) -> None:
        del service
        console = organization_service(session, resources_in=resources_unknown)

        await console.remove_member(agency, "bob", actor_id=APPLICATION)

        assert await roles_held(session, "bob") == set()

    async def test_a_resolver_that_names_more_takes_no_more(
        self, session: AsyncSession, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        elsewhere = organization("elsewhere")
        await service.roles.assign_role("bob", "viewer", scope=X1)
        await service.roles.assign_role("bob", "viewer", scope=elsewhere)
        await service.roles.assign_role("guest", "viewer", scope=P1)

        async def everything(_: str, held: Collection[Scope]) -> Collection[Scope]:
            return [*held, P1, elsewhere]

        greedy = organization_service(session, resources_in=everything)
        await greedy.remove_member(agency, "bob", actor_id=APPLICATION)

        assert await roles_held(session, "bob") == {("organization", "elsewhere")}
        assert await roles_held(session, "guest") == {("resource", "p1")}

    async def test_who_may_remove_whom(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        await service.add_member(agency, "guest", actor_id="ann")
        await service.add_owner(agency, "guest", actor_id="ann")

        with pytest.raises(PermissionDenied, match="member:remove"):
            await service.remove_member(agency, "eve", actor_id="bob")
        # A manager doesn't put an owner out.
        with pytest.raises(PermissionDenied, match=OWNER_ROLE):
            await service.remove_member(agency, "guest", actor_id="eve")
        await service.remove_member(agency, "bob", actor_id="eve")
        await service.remove_member(agency, "guest", actor_id="ann")

        assert await members_of(service, agency) == {"ann", "eve"}
        assert await service.owners(agency) == {"ann"}
        with pytest.raises(NotAMemberError):
            await service.remove_member(agency, "bob", actor_id="ann")

    async def test_a_guest_isnt_a_member(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        await service.grant(
            P1, "guest", "viewer", actor_id="ann", within=[organization(agency)]
        )

        with pytest.raises(NotAMemberError):
            await service.remove_member(agency, "guest", actor_id="ann")
        assert await roles_held(session, "guest") == {("resource", "p1")}

    async def test_deleting_it_deletes_the_rest(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        # A guest's role in the organization, held without belonging to it.
        await service.grant(organization(agency), "guest", "viewer", actor_id="ann")

        with pytest.raises(PermissionDenied, match="organization:delete"):
            await service.delete(agency, actor_id="bob")
        await service.delete(agency, actor_id="ann")
        await session.commit()

        assert await roles_held(session, "guest") == set()
        assert await session.get(Organization, agency) is None
        left = select(OrganizationMembership).where(
            OrganizationMembership.organization_id == agency
        )
        assert (await session.scalars(left)).all() == []
        with pytest.raises(OrganizationNotFoundError):
            await service.delete(agency, actor_id=APPLICATION)


class TestOwners:
    async def test_the_last_one_stays(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        for actor in ("ann", APPLICATION):
            with pytest.raises(LastOwnerError):
                await service.remove_member(agency, "ann", actor_id=actor)
            with pytest.raises(LastOwnerError):
                await service.remove_owner(agency, "ann", actor_id=actor)
        assert await service.owners(agency) == {"ann"}

        await service.add_owner(agency, "bob", actor_id="ann")
        await service.remove_owner(agency, "ann", actor_id="ann")

        assert await service.owners(agency) == {"bob"}
        assert await service.is_member(agency, "ann")

    @pytest.mark.parametrize(("actor", "by"), [("ann", "ann"), (APPLICATION, None)])
    async def test_who_made_one_is_known(
        self,
        service: OrganizationService[Any, Any],
        agency: str,
        session: AsyncSession,
        actor: Actor,
        by: str | None,
    ) -> None:
        await service.add_owner(agency, "guest", actor_id=actor)

        [membership] = [
            m for m in await service.members(agency) if m.subject_id == "guest"
        ]
        assert membership.added_by == by
        assert [by] == list(
            await session.scalars(
                select(RoleAssignment.granted_by).where(
                    RoleAssignment.subject_id == "guest"
                )
            )
        )

    async def test_a_disabled_owner_isnt_one_to_stay_with(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        await service.add_owner(agency, "bob", actor_id="ann")
        bob = await session.get_one(Subject, "bob")
        bob.is_active = False
        await session.commit()

        with pytest.raises(LastOwnerError):
            await service.remove_member(agency, "ann", actor_id="ann")
        # The disabled one may go.
        await service.remove_member(agency, "bob", actor_id="ann")
        assert await service.owners(agency) == {"ann"}

    async def test_without_an_active_owner_the_application_makes_one(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        ann = await session.get_one(Subject, "ann")
        ann.is_active = False
        await session.commit()

        await service.add_owner(agency, "guest", actor_id=APPLICATION)
        await service.remove_member(agency, "ann", actor_id="guest")

        assert await service.owners(agency) == {"guest"}
        assert await members_of(service, agency) == {"bob", "guest"}

    async def test_only_owners_make_and_unmake_owners(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        for actor in ("bob", "eve", "guest"):
            with pytest.raises(PermissionDenied, match=OWNER_ROLE):
                await service.add_owner(agency, actor, actor_id=actor)
            with pytest.raises(PermissionDenied, match=OWNER_ROLE):
                await service.remove_owner(agency, "ann", actor_id=actor)

    async def test_an_owner_is_a_member_once(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        for _ in range(2):
            await service.add_owner(agency, "guest", actor_id="ann")

        assert await members_of(service, agency) == {"ann", "bob", "guest"}
        assert await roles_held(session, "guest") == {("organization", agency)}
        with pytest.raises(RoleAssignmentNotFound):
            await service.remove_owner(agency, "bob", actor_id="ann")

    async def test_the_role_service_neither_gives_nor_takes_it(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        roles = service.roles
        for scope in (None, organization(agency), P1):
            with pytest.raises(SystemRoleError):
                await roles.assign_role("bob", OWNER_ROLE, scope=scope)
        with pytest.raises(SystemRoleError):
            await roles.revoke_role("ann", OWNER_ROLE, scope=organization(agency))
        with pytest.raises(SystemRoleError):
            await service.revoke(
                organization(agency), "ann", OWNER_ROLE, actor_id="ann"
            )
        with pytest.raises(SystemRoleError):
            await roles.update_role(OWNER_ROLE, permissions=[])
        with pytest.raises(SystemRoleError):
            await roles.delete_role(OWNER_ROLE)
        assert await service.owners(agency) == {"ann"}


class TestOwnerRole:
    async def test_it_gets_what_it_misses_and_loses_nothing(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        roles = service.roles
        await roles.ensure_builtin_roles()  # the console, the command line
        await roles.ensure_builtin_roles(owner_permissions=["invoice:read"])
        again = await roles.get_role(OWNER_ROLE)
        await roles.ensure_builtin_roles(owner_permissions=["invoice:read"])

        held = again.get_permissions_list()
        assert sorted(held) == [
            "access:*",
            "invoice:read",
            "member:*",
            "organization:*",
            "project:*",
        ]

    async def test_a_permission_neozen_adds_reaches_an_existing_one(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        role = await service.roles.get_role(OWNER_ROLE)
        await service.roles.role_repository.update_obj(role, permissions="member:*")

        await service.roles.ensure_builtin_roles()

        held = (await service.roles.get_role(OWNER_ROLE)).get_permissions_list()
        assert sorted(held) == ["access:*", "member:*", "organization:*"]

    async def test_a_malformed_permission_changes_nothing(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        before = (await service.roles.get_role(OWNER_ROLE)).permissions
        with pytest.raises(ValueError, match="Invalid permission"):
            await service.roles.ensure_builtin_roles(owner_permissions=["project"])
        assert (await service.roles.get_role(OWNER_ROLE)).permissions == before

    async def test_its_name_is_reserved(self, session: AsyncSession) -> None:
        roles = organization_service(session, resources_in=no_resources).roles
        with pytest.raises(RoleAlreadyExists):
            await roles.create_role(OWNER_ROLE, ["a:b"])

    async def test_a_role_that_took_it_before_is_reported(
        self, session: AsyncSession
    ) -> None:
        roles = organization_service(session, resources_in=no_resources).roles
        await roles.role_repository.create(
            id="r", name=OWNER_ROLE, permissions="a:b", is_system=False
        )
        with pytest.raises(SystemRoleError, match="take the name"):
            await roles.ensure_builtin_roles()


class TestGrants:
    async def test_an_editor_gives_access_to_a_project(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        within = [P1, organization(agency)]

        await service.grant(P1, "guest", "viewer", actor_id="bob", within=within)

        assert await roles_held(session, "guest") == {("resource", "p1")}
        # Not a role in the organization, nor more than he holds.
        with pytest.raises(PermissionDenied, match="member:invite"):
            await service.grant(organization(agency), "guest", "viewer", actor_id="bob")
        with pytest.raises(PermissionDenied, match="member:invite"):
            await service.grant(P1, "guest", "manager", actor_id="bob", within=within)
        await service.revoke(P1, "guest", "viewer", actor_id="bob", within=within)
        assert await roles_held(session, "guest") == set()

    async def test_in_the_resources_organization_only(
        self, service: OrganizationService[Any, Any], ids: dict[str, str]
    ) -> None:
        within = [X1, organization(ids["other"])]
        for actor in ("bob", "ann"):
            with pytest.raises(PermissionDenied, match="access:grant"):
                await service.grant(
                    X1, "guest", "viewer", actor_id=actor, within=within
                )
            with pytest.raises(PermissionDenied, match="access:revoke"):
                await service.revoke(
                    X1, "guest", "viewer", actor_id=actor, within=within
                )

    async def test_a_role_on_the_resource_itself_counts(
        self, service: OrganizationService[Any, Any], session: AsyncSession
    ) -> None:
        await service.roles.assign_role("guest", "editor", scope=P1)

        await service.grant(P1, "root", "viewer", actor_id="guest")

        assert await roles_held(session, "root") == {("resource", "p1")}
        with pytest.raises(PermissionDenied):
            await service.grant(P2, "root", "viewer", actor_id="guest")

    async def test_a_role_elsewhere_isnt_held_here(
        self, service: OrganizationService[Any, Any], agency: str, ids: dict[str, str]
    ) -> None:
        """Eve may invite in the agency, and edits in her own organization."""
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        await service.roles.assign_role(
            "eve", "editor", scope=organization(ids["other"])
        )
        with pytest.raises(PermissionDenied, match="project:write"):
            await service.grant(organization(agency), "guest", "editor", actor_id="eve")

    async def test_a_superuser_may(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.roles.assign_role("root", "superuser")

        await service.grant(organization(agency), "guest", "editor", actor_id="root")
        # But only owners make owners.
        with pytest.raises(PermissionDenied):
            await service.add_owner(agency, "guest", actor_id="root")

    async def test_revoking_in_the_organization(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        scope = organization(agency)
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        with pytest.raises(PermissionDenied, match="member:remove"):
            await service.revoke(scope, "eve", "manager", actor_id="bob")
        # Eve may remove, but not a role she couldn't give.
        with pytest.raises(PermissionDenied, match="project:write"):
            await service.revoke(scope, "bob", "editor", actor_id="eve")
        await service.revoke(scope, "bob", "editor", actor_id="ann")

        assert await roles_held(session, "bob") == set()
        assert await service.is_member(agency, "bob")
        with pytest.raises(RoleAssignmentNotFound):
            await service.revoke(scope, "bob", "editor", actor_id="ann")

    async def test_an_applications_own_tenants(
        self, service: OrganizationService[Any, Any], session: AsyncSession
    ) -> None:
        """Their ids aren't in NeoZen's table."""
        await service.roles.assign_role("bob", "editor", scope=organization("tenant"))

        await service.grant(
            P1, "guest", "viewer", actor_id="bob", within=[organization("tenant")]
        )

        assert await roles_held(session, "guest") == {("resource", "p1")}

    async def test_removing_a_scope_removes_what_was_given_in_it(
        self, service: OrganizationService[Any, Any], session: AsyncSession
    ) -> None:
        for person in ("bob", "guest"):
            for scope in (P1, P2, resource("document", "p1")):
                await service.roles.assign_role(person, "viewer", scope=scope)
        await service.roles.assign_role(
            "guest", "viewer", scope_type=ScopeType.RESOURCE, scope_id="p1"
        )

        await service.revoke_in(P1)
        await session.commit()

        left = (
            await session.execute(
                select(RoleAssignment.resource_type, RoleAssignment.scope_id).where(
                    RoleAssignment.subject_id == "guest"
                )
            )
        ).all()
        assert {tuple(row) for row in left} == {
            ("project", "p2"),
            ("document", "p1"),
            (None, "p1"),
        }


async def test_a_grant_doesnt_change_the_organization(
    service: OrganizationService[Any, Any], session: AsyncSession, agency: str
) -> None:
    """The lock is an update, which leaves when it changed alone."""
    long_ago = datetime(2020, 1, 1, tzinfo=UTC)
    found = await session.get_one(Organization, agency)
    found.updated_at = long_ago
    await session.commit()

    await service.grant(organization(agency), "guest", "viewer", actor_id="ann")
    await session.commit()
    await session.refresh(found)

    assert ensure_utc(found.updated_at) == long_ago


class TestHeldUntilADate:
    """What one holds for a time isn't made permanent, by giving it."""

    @pytest.fixture
    async def temporary(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        """Eve edits and manages here for an hour, and views for good."""
        until = datetime.now(UTC) + timedelta(hours=1)
        for role in ("editor", "manager"):
            await service.roles.assign_role(
                "eve", role, scope=organization(agency), expires_at=until
            )
        await service.roles.assign_role("eve", "viewer", scope=P1)

    @pytest.mark.usefixtures("temporary")
    @pytest.mark.parametrize("to", ["eve", "guest"])
    async def test_it_isnt_given(
        self, service: OrganizationService[Any, Any], agency: str, to: str
    ) -> None:
        within = [P1, organization(agency)]
        for given in (
            service.grant(P1, to, "editor", actor_id="eve", within=within),
            service.grant(organization(agency), to, "manager", actor_id="eve"),
            service.add_member(agency, to, actor_id="eve", roles=["editor"]),
        ):
            with pytest.raises(PermissionDenied):
                await given
        # What they hold without an end is theirs to give.
        await service.grant(P1, to, "viewer", actor_id="eve", within=within)

    @pytest.mark.usefixtures("temporary")
    async def test_it_may_be_taken_from_others(
        self, service: OrganizationService[Any, Any], agency: str, session: AsyncSession
    ) -> None:
        await service.revoke(organization(agency), "bob", "editor", actor_id="eve")
        assert await roles_held(session, "bob") == set()

    async def test_an_owner_gives_whatever_they_hold(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        until = datetime.now(UTC) + timedelta(hours=1)
        await service.roles.assign_role("ann", "manager", expires_at=until)
        await service.grant(organization(agency), "guest", "manager", actor_id="ann")


class TestAtOnce:
    @pytest.mark.parametrize("other", ["revoke_in", "remove_member"])
    async def test_what_both_take_is_gone(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        session_factory: Sessions,
        application: Application,
        agency: str,
        other: str,
    ) -> None:
        """The second finds it gone already, which isn't a failure."""
        people = ("bob", *(f"p{n}" for n in range(20)))
        session.add_all(
            Subject(id=p, email=f"{p}@example.com") for p in people if p != "bob"
        )
        for person in people:
            await service.roles.assign_role(person, "viewer", scope=P1)
        await session.commit()

        async def take(how: str) -> None:
            async with session_factory() as db:
                late = organization_service(db, resources_in=application)
                if how == "remove_member":
                    await late.remove_member(agency, "bob", actor_id="ann")
                else:
                    await late.revoke_in(P1)
                await db.commit()

        await at_once(partial(take, "revoke_in"), partial(take, other))

        for person in people:
            assert ("resource", "p1") not in await roles_held(session, person)

    @staticmethod
    async def _outcome(
        session_factory: Sessions,
        outcomes: list[str],
        change: Callable[[OrganizationService[Any, Any]], Awaitable[Any]],
    ) -> None:
        async with session_factory() as db:
            service = organization_service(db, resources_in=no_resources)
            try:
                await change(service)
                await db.commit()
                outcomes.append("done")
            except (LastOwnerError, PermissionDenied) as e:
                outcomes.append(type(e).__name__)

    @pytest.mark.parametrize("how", ["remove_member", "remove_owner"])
    async def test_two_owners_leaving_leave_one(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        session_factory: Sessions,
        agency: str,
        how: str,
    ) -> None:
        await service.add_owner(agency, "bob", actor_id="ann")
        await session.commit()
        outcomes: list[str] = []

        await at_once(
            *(
                partial(
                    self._outcome,
                    session_factory,
                    outcomes,
                    lambda s, p=person: getattr(s, how)(agency, p, actor_id=p),
                )
                for person in ("ann", "bob")
            )
        )

        assert sorted(outcomes) == ["LastOwnerError", "done"]
        assert len(await service.owners(agency)) == 1

    async def test_the_same_person_added_several_times_is_a_member_once(
        self,
        service: OrganizationService[Any, Any],
        session_factory: Sessions,
        agency: str,
    ) -> None:
        outcomes: list[str] = []
        add = partial(
            self._outcome,
            session_factory,
            outcomes,
            lambda s: s.add_member(agency, "guest", actor_id="ann", roles=["viewer"]),
        )

        await at_once(add, add, add, add)

        assert outcomes == ["done"] * 4
        assert await members_of(service, agency) == {"ann", "bob", "guest"}

    @pytest.mark.parametrize("where", ["organization", "resource"])
    async def test_two_people_taking_each_others_role_leave_one(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        session_factory: Sessions,
        agency: str,
        where: str,
    ) -> None:
        """Each still held it when checked, if neither waited for the other."""
        scope = organization(agency) if where == "organization" else P1
        role = "manager" if where == "organization" else "editor"
        await service.roles.revoke_role("bob", "editor", scope=organization(agency))
        for person in ("bob", "guest"):
            await service.roles.assign_role(person, role, scope=scope)
        await session.commit()
        outcomes: list[str] = []

        await at_once(
            *(
                partial(
                    self._outcome,
                    session_factory,
                    outcomes,
                    lambda s, me=me, other=other: s.revoke(
                        scope,
                        other,
                        role,
                        actor_id=me,
                        within=[P1, organization(agency)],
                    ),
                )
                for me, other in (("bob", "guest"), ("guest", "bob"))
            )
        )

        assert sorted(outcomes) == ["PermissionDenied", "done"]
