"""Invitations to an organization, and to roles in it or on resources."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.authz import (
    OWNER_ROLE,
    PermissionDenied,
    Scope,
    ScopeType,
    SystemRoleError,
    organization,
    resource,
)
from neozen.core.groups import InvitationConfig, InvitationService
from neozen.core.groups.invitations import (
    InvitationAlreadyUsedError,
    InvitationEmailError,
    InvitationError,
    InvitationExpiredError,
    InvitationNotAllowedError,
    InvitationNotFoundError,
    InvitationStatus,
)
from neozen.core.organizations import (
    Grant,
    OrganizationNotFoundError,
    OrganizationService,
    no_resources,
)
from neozen.storage.sqlalchemy import invitation_service, organization_service
from neozen.storage.sqlalchemy.models import Invitation, InvitationGrant, Subject
from neozen.storage.sqlalchemy.repositories import InvitationRepository
from tests.concurrency import at_once

from .conftest import P1, P2, Sessions, members_of, roles_held

pytestmark = pytest.mark.anyio

GUEST = "guest@example.com"
VIEW_P1 = Grant("viewer", P1)
VIEW_P2 = Grant("viewer", P2)
Invite = Callable[..., Awaitable[str]]


def _invitations(
    session: AsyncSession, service: OrganizationService[Any, Any]
) -> InvitationService[Any]:
    return invitation_service(session, InvitationConfig(), "a key", service)


@pytest.fixture
async def invitations(
    session: AsyncSession, service: OrganizationService[Any, Any]
) -> InvitationService[Any]:
    for name in ("guest", "eve"):
        (await session.get_one(Subject, name)).is_verified = True
    await session.commit()
    return _invitations(session, service)


@pytest.fixture
def invite(invitations: InvitationService[Any], agency: str) -> Invite:
    """Invite the guest, on Ann's authority unless told otherwise."""

    async def invite(
        *grants: Grant, as_member: bool = False, email: str = GUEST, **options: Any
    ) -> str:
        _, token = await invitations.create_invitation(
            email,
            **{"invited_by": "ann", "organization_id": agency} | options,
            as_member=as_member,
            grants=grants,
        )
        return token

    return invite


async def _pending(session: AsyncSession) -> int:
    statement = (
        select(func.count())
        .select_from(Invitation)
        .where(Invitation.status == InvitationStatus.PENDING)
    )
    return await session.scalar(statement) or 0


async def _status(session: AsyncSession) -> list[str]:
    statement = select(Invitation.status).order_by(Invitation.created_at)
    return list(await session.scalars(statement))


class TestAccepting:
    @pytest.mark.parametrize("any_email", [False, True])
    async def test_a_disabled_account_doesnt(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
        any_email: bool,
    ) -> None:
        token = await invite(as_member=True)
        (await session.get_one(Subject, "guest")).is_active = False
        await session.flush()

        with pytest.raises(InvitationError, match="disabled"):
            await invitations.accept(token, subject_id="guest", any_email=any_email)
        assert await members_of(service, agency) == {"ann", "bob"}
        assert await _pending(session) == 1

    async def test_a_member_with_a_role(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        token = await invite(
            Grant("editor", organization(agency)), VIEW_P1, as_member=True
        )

        details = await invitations.accept(token, subject_id="guest")

        assert (details.organization_id, details.as_member) == (agency, True)
        assert details.grants == {Grant("editor", organization(agency)), VIEW_P1}
        assert await members_of(service, agency) == {"ann", "bob", "guest"}
        assert await roles_held(session, "guest") == {
            ("organization", agency),
            ("resource", "p1"),
        }
        [membership] = [
            m for m in await service.members(agency) if m.subject_id == "guest"
        ]
        assert membership.added_by == "ann"
        with pytest.raises(InvitationAlreadyUsedError):
            await invitations.accept(token, subject_id="guest")

    async def test_a_guest_isnt_a_member(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        await invitations.accept(await invite(VIEW_P1), subject_id="guest")

        assert await roles_held(session, "guest") == {("resource", "p1")}
        assert not await service.is_member(agency, "guest")

    async def test_a_member_already_gets_the_rest(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        await service.add_member(agency, "guest", actor_id="ann")

        token = await invite(VIEW_P1, as_member=True)
        await invitations.accept(token, subject_id="guest")

        assert await roles_held(session, "guest") == {("resource", "p1")}
        assert await members_of(service, agency) == {"ann", "bob", "guest"}

    async def test_the_applications_groups_and_roles_come_with_it(
        self, invitations: InvitationService[Any], invite: Invite
    ) -> None:
        token = await invite(VIEW_P1, group_ids=["g1"], role_names=["r1"])

        details = await invitations.accept(token, subject_id="guest")

        assert (details.group_ids, details.role_names) == (["g1"], ["r1"])

    async def test_an_invitation_without_either_is_what_it_was(
        self, invitations: InvitationService[Any]
    ) -> None:
        first, token = await invitations.create_invitation(GUEST, role_names=["user"])
        second, _ = await invitations.create_invitation(GUEST, role_names=["user"])

        assert first.id != second.id
        details = await invitations.accept_invitation(token, accepted_by="guest")
        assert (details.role_names, details.grants) == (["user"], frozenset())

    async def test_what_it_gives_isnt_lost_by_the_other_way_to_accept(
        self, invitations: InvitationService[Any], invite: Invite
    ) -> None:
        token = await invite(VIEW_P1)

        with pytest.raises(InvitationError, match=r"use accept\(\)"):
            await invitations.accept_invitation(token, accepted_by="guest")
        await invitations.accept(token, subject_id="guest")

    async def test_expired(
        self, invitations: InvitationService[Any], invite: Invite, session: AsyncSession
    ) -> None:
        token = await invite(VIEW_P1)
        invitation = await invitations.get_invitation_by_token(token)
        invitation.expires_at = datetime.now(UTC) - timedelta(days=1)
        await session.flush()

        with pytest.raises(InvitationExpiredError):
            await invitations.accept(token, subject_id="guest")
        assert await roles_held(session, "guest") == set()


class TestTheEmail:
    async def test_it_must_match_and_be_verified(
        self, invitations: InvitationService[Any], invite: Invite, session: AsyncSession
    ) -> None:
        token = await invite(VIEW_P1)
        guest = await session.get_one(Subject, "guest")
        guest.is_verified = False
        await session.flush()

        for person in ("guest", "eve", "nobody"):
            with pytest.raises(InvitationEmailError):
                await invitations.accept(token, subject_id=person)
        assert await _pending(session) == 1

        guest.is_verified = True
        await session.flush()
        await invitations.accept(token, subject_id="guest")

    async def test_whatever_its_case(
        self, invitations: InvitationService[Any], invite: Invite
    ) -> None:
        token = await invite(VIEW_P1, email="Guest@Example.com")
        await invitations.accept(token, subject_id="guest")

    async def test_the_application_may_take_another(
        self, invitations: InvitationService[Any], invite: Invite, session: AsyncSession
    ) -> None:
        token = await invite(VIEW_P1)

        await invitations.accept(token, subject_id="eve", any_email=True)

        assert ("resource", "p1") in await roles_held(session, "eve")
        with pytest.raises(InvitationEmailError):
            await invitations.accept(
                await invite(VIEW_P2), subject_id="nobody", any_email=True
            )


class TestWhoMayInvite:
    async def test_what_they_could_give(
        self,
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        ids: dict[str, str],
        session: AsyncSession,
    ) -> None:
        await service.add_member(agency, "eve", actor_id="ann", roles=["manager"])
        # An editor shares a project, and adds no member.
        await invite(VIEW_P1, invited_by="bob")
        refused: list[Callable[[], Awaitable[Any]]] = [
            partial(invite, as_member=True, invited_by="bob"),
            partial(invite, Grant("viewer", organization(agency)), invited_by="bob"),
            partial(invite, Grant("manager", P1), invited_by="bob"),
            # A manager adds members, and shares no project.
            partial(invite, VIEW_P1, invited_by="eve"),
            partial(invite, VIEW_P1, as_member=True, invited_by="eve"),
            partial(
                invite,
                Grant("editor", organization(agency)),
                as_member=True,
                invited_by="eve",
            ),
            # Nor anyone in an organization that isn't theirs.
            partial(invite, as_member=True, organization_id=ids["other"]),
            partial(invite, VIEW_P1, invited_by="guest"),
        ]
        for attempt in refused:
            with pytest.raises(PermissionDenied):
                await attempt()
        await invite(
            Grant("viewer", organization(agency)), as_member=True, invited_by="eve"
        )
        assert await _pending(session) == 2

    @pytest.mark.parametrize("role", [OWNER_ROLE, "superuser"])
    @pytest.mark.parametrize("by", ["ann", None], ids=["owner", "application"])
    async def test_no_system_role(
        self, invite: Invite, agency: str, role: str, by: str | None
    ) -> None:
        for scope in (organization(agency), P1):
            with pytest.raises(SystemRoleError):
                await invite(Grant(role, scope), invited_by=by)

    async def test_what_makes_no_sense(
        self, invitations: InvitationService[Any], invite: Invite, ids: dict[str, str]
    ) -> None:
        senseless: list[Callable[[], Awaitable[Any]]] = [
            invite,
            partial(invite, as_member=True, organization_id=None),
            partial(invite, Grant("viewer", organization(ids["other"]))),
            partial(invite, Grant("viewer", Scope(ScopeType.TEAM, "t"))),
        ]
        for attempt in senseless:
            with pytest.raises(ValueError, match=r"Say what|member|no role"):
                await attempt()
        with pytest.raises(OrganizationNotFoundError):
            await invite(as_member=True, organization_id="nothing")
        assert await invitations.list_pending() == []

    async def test_an_application_with_its_own_tenants(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        session: AsyncSession,
    ) -> None:
        """On its own authority: NeoZen doesn't know the tenant."""
        grants = [Grant("viewer", organization("tenant")), VIEW_P1]

        token = await invite(*grants, organization_id=None, invited_by=None)
        await invitations.accept(token, subject_id="guest")

        assert await roles_held(session, "guest") == {
            ("organization", "tenant"),
            ("resource", "p1"),
        }

    async def test_a_service_without_organizations_says_so(
        self, session: AsyncSession, agency: str
    ) -> None:
        plain = InvitationService(
            InvitationConfig(), InvitationRepository(session=session), "key"
        )
        with pytest.raises(ValueError, match="organizations="):
            await plain.create_invitation(GUEST, organization_id=agency, as_member=True)


class TestTheInviter:
    """Must still be allowed when it is accepted."""

    @pytest.mark.parametrize(
        "what", ["removed", "demoted", "disabled", "deleted", "role widened"]
    )
    async def test_no_longer_allowed(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
        what: str,
    ) -> None:
        token = await invite(VIEW_P1, invited_by="bob")
        bob = await session.get_one(Subject, "bob")
        scope = organization(agency)
        if what == "removed":
            await service.remove_member(agency, "bob", actor_id="ann")
        elif what == "demoted":
            await service.revoke(scope, "bob", "editor", actor_id="ann")
        elif what == "disabled":
            bob.is_active = False
        elif what == "deleted":
            # The database empties invited_by, as for the application's own.
            await session.delete(bob)
        else:
            await service.roles.update_role("viewer", permissions=["invoice:read"])
        await session.commit()
        session.expire_all()

        with pytest.raises(InvitationNotAllowedError):
            await invitations.accept(token, subject_id="guest")
        await session.commit()

        assert await roles_held(session, "guest") == set()
        assert await _status(session) == ["revoked"]
        with pytest.raises(InvitationAlreadyUsedError):
            await invitations.accept(token, subject_id="guest")

    async def test_the_application_is_always_allowed(
        self, invitations: InvitationService[Any], invite: Invite, session: AsyncSession
    ) -> None:
        token = await invite(VIEW_P1, invited_by=None)

        await invitations.accept(token, subject_id="guest")

        assert await roles_held(session, "guest") == {("resource", "p1")}

    async def test_a_deleted_organization_invites_nobody(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        member = await invite(as_member=True)
        guest = await invite(VIEW_P1, invited_by=None)

        await service.delete(agency, actor_id="ann")
        await session.commit()

        for token in (member, guest):
            with pytest.raises(InvitationAlreadyUsedError, match="revoked"):
                await invitations.accept(token, subject_id="guest")

    async def test_nor_one_whose_row_alone_is_gone(
        self,
        invitations: InvitationService[Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        token = await invite(as_member=True, invited_by=None)
        invitation = await invitations.get_invitation_by_token(token)
        invitation.organization_id = None  # what the database does
        await session.flush()

        with pytest.raises(InvitationNotAllowedError):
            await invitations.accept(token, subject_id="guest")
        del agency


class TestAskedAgain:
    async def test_for_the_same_it_is_renewed(
        self,
        invitations: InvitationService[Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        first = await invite(VIEW_P1, as_member=True, message="one")
        before = await invitations.get_invitation_by_token(first)
        kept, expiry = before.id, before.expires_at

        second = await invite(
            Grant("editor", P1), as_member=True, message="two", email=GUEST.upper()
        )

        again = await invitations.get_invitation_by_token(second)
        assert again.id == kept
        assert again.message == "two"
        assert again.expires_at > expiry
        # The roles asked now, in place of the first's.
        assert await invitations.grants_of(again) == {Grant("editor", P1)}
        with pytest.raises(InvitationNotFoundError):
            await invitations.accept(first, subject_id="guest")
        await invitations.accept(second, subject_id="guest")
        assert await _pending(session) == 0
        rows = select(func.count()).select_from(InvitationGrant)
        assert await session.scalar(rows) == 1

    async def test_by_another_they_answer_for_it(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
    ) -> None:
        await invite(VIEW_P1, invited_by="bob")
        token = await invite(VIEW_P1, invited_by="ann")
        await service.remove_member(agency, "bob", actor_id="ann")

        await invitations.accept(token, subject_id="guest")

    async def test_from_the_application_to_a_person(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
    ) -> None:
        """It is the person's from then on."""
        await invite(VIEW_P1, invited_by=None)
        token = await invite(VIEW_P1, invited_by="bob")
        await service.remove_member(agency, "bob", actor_id="ann")

        with pytest.raises(InvitationNotAllowedError):
            await invitations.accept(token, subject_id="guest")

    async def test_for_something_else_it_is_another(
        self,
        invitations: InvitationService[Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        tokens = [
            await invite(VIEW_P1),
            await invite(VIEW_P2),
            await invite(VIEW_P1, VIEW_P2),
            await invite(VIEW_P1, as_member=True),
            await invite(as_member=True),
            await invite(VIEW_P1, email="eve@example.com"),
            await invite(VIEW_P1, organization_id=None, invited_by=None),
            await invite(Grant("viewer", resource("document", "p1"))),
            await invite(Grant("viewer", organization(agency))),
        ]
        assert await _pending(session) == len(tokens)

        # Accepting one leaves the others.
        await invitations.accept(tokens[0], subject_id="guest")
        assert await roles_held(session, "guest") == {("resource", "p1")}
        await invitations.accept(tokens[1], subject_id="guest")
        assert await _pending(session) == len(tokens) - 2

    async def test_once_accepted_it_is_another(
        self, invitations: InvitationService[Any], invite: Invite, session: AsyncSession
    ) -> None:
        await invitations.accept(await invite(VIEW_P1), subject_id="guest")

        await invitations.accept(await invite(VIEW_P1), subject_id="guest")

        assert await _status(session) == ["accepted", "accepted"]

    async def test_a_refused_renewal_changes_nothing(
        self, invitations: InvitationService[Any], invite: Invite
    ) -> None:
        token = await invite(VIEW_P1, invited_by="bob")

        with pytest.raises(PermissionDenied):
            await invite(Grant("manager", P1), invited_by="bob")

        invitation = await invitations.get_invitation_by_token(token)
        assert await invitations.grants_of(invitation) == {VIEW_P1}


class TestTakingBack:
    async def test_whoever_may_send_it_may(
        self, invitations: InvitationService[Any], invite: Invite, agency: str
    ) -> None:
        await invite(as_member=True)
        await invite(VIEW_P1, invited_by="ann")
        for one in await invitations.list_pending_for_organization(agency):
            actor = "ann" if one.as_member else "bob"
            await invitations.revoke_invitation(one.id, actor_id=actor)
        assert await invitations.list_pending_for_organization(agency) == []

    @pytest.mark.parametrize("actor", ["eve", "bob", "guest", "nobody"])
    async def test_nobody_else(
        self,
        invitations: InvitationService[Any],
        invite: Invite,
        agency: str,
        actor: str,
    ) -> None:
        """Eve owns another organization; Bob shares projects, adds no member."""
        token = await invite(as_member=True)
        [one] = await invitations.list_pending_for_organization(agency)
        with pytest.raises(PermissionDenied):
            await invitations.revoke_invitation(one.id, actor_id=actor)
        await invitations.accept(token, subject_id="guest")

    async def test_one_of_no_organization_is_the_applications(
        self, invitations: InvitationService[Any]
    ) -> None:
        one, _ = await invitations.create_invitation(GUEST, role_names=["viewer"])
        with pytest.raises(PermissionDenied):
            await invitations.revoke_invitation(one.id, actor_id="ann")
        await invitations.revoke_invitation(one.id)
        assert await invitations.list_pending() == []


class TestWithdrawing:
    async def test_a_resource_that_is_deleted_or_moves(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        session: AsyncSession,
    ) -> None:
        only = await invite(VIEW_P1)
        both = await invite(VIEW_P1, VIEW_P2)
        member = await invite(VIEW_P1, as_member=True)
        applications = await invite(
            VIEW_P1, email="eve@example.com", role_names=["user"]
        )
        other = await invite(Grant("viewer", resource("document", "p1")))

        await service.withdraw_in(P1)
        await session.flush()

        with pytest.raises(InvitationAlreadyUsedError, match="revoked"):
            await invitations.validate_token(only)
        left = {
            token: await invitations.grants_of(await invitations.validate_token(token))
            for token in (both, member, applications, other)
        }
        assert left == {
            both: {VIEW_P2},
            member: frozenset(),
            applications: frozenset(),
            other: {Grant("viewer", resource("document", "p1"))},
        }

    async def test_revoking_in_a_scope_withdraws_too(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
    ) -> None:
        token = await invite(VIEW_P1)

        await service.revoke_in(P1)

        with pytest.raises(InvitationAlreadyUsedError):
            await invitations.accept(token, subject_id="guest")

    async def test_an_expired_one_isnt_pending(
        self,
        invitations: InvitationService[Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        await invite(as_member=True)
        [one] = await invitations.list_pending_for_organization(agency)
        one.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        await session.flush()

        assert await invitations.list_pending_for_organization(agency) == []
        assert await invitations.list_pending_for_email(GUEST) == []
        assert await invitations.list_pending() == []
        # Asked again, it is renewed all the same.
        await invite(as_member=True)
        assert await invitations.list_pending_for_organization(agency) == [one]

    async def test_an_organization_takes_all_its_invitations(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        ids: dict[str, str],
        session: AsyncSession,
    ) -> None:
        for token_of in (
            partial(invite, as_member=True),
            partial(invite, VIEW_P1),
            partial(invite, Grant("viewer", organization(agency))),
        ):
            await token_of()
        kept = await invite(
            as_member=True, organization_id=ids["other"], invited_by="eve"
        )
        assert len(await invitations.list_pending_for_organization(agency)) == 3

        await service.withdraw_in(organization(agency))
        await session.flush()

        assert await invitations.list_pending_for_organization(agency) == []
        await invitations.accept(kept, subject_id="guest")

    async def test_an_accepted_one_isnt_touched(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        session: AsyncSession,
    ) -> None:
        token = await invite(VIEW_P1)
        await invitations.accept(token, subject_id="guest")

        await service.withdraw_in(P1)
        await session.flush()

        assert await _status(session) == ["accepted"]
        accepted = await invitations.get_invitation_by_token(token)
        assert await invitations.grants_of(accepted) == {VIEW_P1}
        assert await roles_held(session, "guest") == {("resource", "p1")}

    async def test_a_role_that_is_deleted_is_given_to_nobody(
        self,
        invitations: InvitationService[Any],
        service: OrganizationService[Any, Any],
        invite: Invite,
        agency: str,
        session: AsyncSession,
    ) -> None:
        token = await invite(VIEW_P1, as_member=True)
        await service.roles.delete_role("viewer")
        await session.commit()

        await invitations.accept(token, subject_id="guest")

        assert await roles_held(session, "guest") == set()
        assert "guest" in await members_of(service, agency)


class TestAtOnce:
    @staticmethod
    async def _try(
        session_factory: Sessions,
        outcomes: list[str],
        work: Callable[
            [InvitationService[Any], OrganizationService[Any, Any]], Awaitable[Any]
        ],
    ) -> None:
        async with session_factory() as db:
            organizations = organization_service(db, resources_in=no_resources)
            try:
                await work(_invitations(db, organizations), organizations)
                await db.commit()
                outcomes.append("done")
            except (InvitationError, PermissionDenied) as e:
                await db.rollback()
                outcomes.append(type(e).__name__)

    async def test_accepted_once(
        self,
        invite: Invite,
        session: AsyncSession,
        session_factory: Sessions,
        agency: str,
        service: OrganizationService[Any, Any],
    ) -> None:
        token = await invite(VIEW_P1, as_member=True)
        await session.commit()
        outcomes: list[str] = []
        accept = partial(
            self._try,
            session_factory,
            outcomes,
            lambda i, _: i.accept(token, subject_id="guest"),
        )

        await at_once(accept, accept, accept)

        assert sorted(outcomes) == ["InvitationAlreadyUsedError"] * 2 + ["done"]
        assert "guest" in await members_of(service, agency)

    async def test_asked_at_once_it_is_one(
        self,
        invite: Invite,
        session: AsyncSession,
        session_factory: Sessions,
        agency: str,
    ) -> None:
        del invite
        await session.commit()
        outcomes: list[str] = []
        ask = partial(
            self._try,
            session_factory,
            outcomes,
            lambda i, _: i.create_invitation(
                GUEST, invited_by="ann", organization_id=agency, grants=[VIEW_P1]
            ),
        )

        await at_once(ask, ask, ask)

        assert outcomes == ["done"] * 3
        assert await _pending(session) == 1

    async def test_the_inviter_removed_meanwhile(
        self,
        invite: Invite,
        session: AsyncSession,
        session_factory: Sessions,
        agency: str,
    ) -> None:
        """Accepted before it, or not at all."""
        token = await invite(VIEW_P1, invited_by="bob")
        await session.commit()
        outcomes: list[str] = []

        await at_once(
            partial(
                self._try,
                session_factory,
                outcomes,
                lambda _, o: o.remove_member(agency, "bob", actor_id="ann"),
            ),
            partial(
                self._try,
                session_factory,
                outcomes,
                lambda i, _: i.accept(token, subject_id="guest"),
            ),
        )

        held = await roles_held(session, "guest")
        assert held == ({("resource", "p1")} if outcomes == ["done"] * 2 else set())
        assert set(outcomes) <= {"done", "InvitationNotAllowedError"}

    async def test_an_old_link_isnt_accepted_once_renewed(
        self, invite: Invite, session: AsyncSession, session_factory: Sessions
    ) -> None:
        token = await invite(VIEW_P1)
        await session.commit()

        async with session_factory() as accepting:
            organizations = organization_service(accepting, resources_in=no_resources)
            late = _invitations(accepting, organizations)
            stale = await late.validate_token(token)  # read before the renewal
            await invite(VIEW_P1)
            await session.commit()

            assert not await late.repository.settle(
                stale, InvitationStatus.ACCEPTED.value
            )


async def test_listing_an_organizations(
    invitations: InvitationService[Any], invite: Invite, agency: str
) -> None:
    await invite(VIEW_P1)
    await invite(as_member=True, email="eve@example.com")
    await invitations.create_invitation("other@example.com")

    page = {
        i.email: (i.as_member, await invitations.grants_of(i))
        for i in await invitations.list_pending_for_organization(agency)
    }

    assert page == {GUEST: (False, {VIEW_P1}), "eve@example.com": (True, frozenset())}
