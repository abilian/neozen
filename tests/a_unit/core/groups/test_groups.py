"""Tests for groups, memberships, and invitations."""

from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest

from neozen.core.groups.invitations import (
    InvitationAlreadyUsedError,
    InvitationConfig,
    InvitationError,
    InvitationExpiredError,
    InvitationNotFoundError,
    InvitationService,
    InvitationStatus,
)
from neozen.core.groups.models import (
    GroupRole,
    MembersChange,
)
from neozen.core.groups.service import (
    GroupAlreadyExistsError,
    GroupError,
    GroupNotFoundError,
    GroupService,
    InsufficientPermissionsError,
    ManagedGroupError,
    NotAMemberError,
)
from neozen.core.organizations import APPLICATION
from tests.conftest import USES_WHAT_GOES

# The membership roles, the owners and admins of groups: 0.15 removes them.
pytestmark = USES_WHAT_GOES

# =============================================================================
# Mock Repositories
# =============================================================================


@dataclass
class MockGroup:
    id: str
    name: str
    description: str
    created_at: datetime
    created_by: str | None
    managed_by: str | None = None
    external_id: str | None = None
    organization_id: str | None = None


@dataclass
class MockMembership:
    id: str
    group_id: str
    subject_id: str
    role: str
    joined_at: datetime


class MockGroupRepository:
    def __init__(self) -> None:
        self._groups: list[MockGroup] = []

    async def create(self, **data: Any) -> MockGroup:
        group = MockGroup(**data)
        self._groups.append(group)
        return group

    async def get_by_id(self, group_id: str) -> MockGroup | None:
        for g in self._groups:
            if g.id == group_id:
                return g
        return None

    async def get_by_name(
        self,
        name: str,
        managed_by: str | None = None,
        organization_id: str | None = None,
    ) -> MockGroup | None:
        for g in self._groups:
            if (g.name, g.managed_by, g.organization_id) == (
                name,
                managed_by,
                organization_id,
            ):
                return g
        return None

    async def list_all(self) -> list[MockGroup]:
        return list(self._groups)

    async def lock(self, group_id: str) -> bool:
        return await self.get_by_id(group_id) is not None

    async def update_obj(self, obj: MockGroup, **data: Any) -> MockGroup:
        for k, v in data.items():
            setattr(obj, k, v)
        return obj

    async def delete(self, obj: MockGroup) -> None:
        self._groups.remove(obj)


class MockMembershipRepository:
    def __init__(self) -> None:
        self._members: list[MockMembership] = []
        self.active_subjects: set[str] = set()

    async def create(self, **data: Any) -> MockMembership:
        m = MockMembership(**data)
        self._members.append(m)
        return m

    async def get_membership(
        self, group_id: str, subject_id: str
    ) -> MockMembership | None:
        for m in self._members:
            if m.group_id == group_id and m.subject_id == subject_id:
                return m
        return None

    async def list_for_group(self, group_id: str) -> list[MockMembership]:
        return [m for m in self._members if m.group_id == group_id]

    async def list_for_subject(self, subject_id: str) -> list[MockMembership]:
        return [m for m in self._members if m.subject_id == subject_id]

    async def update_obj(self, obj: MockMembership, **data: Any) -> MockMembership:
        for k, v in data.items():
            setattr(obj, k, v)
        return obj

    async def delete(self, obj: MockMembership) -> None:
        self._members.remove(obj)

    async def change_members(
        self, group_id: str, *, add: Collection[str], remove: Collection[str]
    ) -> MembersChange:
        members = {m.subject_id for m in self._members if m.group_id == group_id}
        return self._change(
            group_id, set(add) - set(remove) - members, set(remove) & members
        )

    async def set_members(
        self, group_id: str, subject_ids: Collection[str]
    ) -> MembersChange:
        members = {m.subject_id for m in self._members if m.group_id == group_id}
        wanted = set(subject_ids)
        return self._change(group_id, wanted - members, members - wanted)

    def _change(self, group_id: str, came: set[str], left: set[str]) -> MembersChange:
        self._members = [
            m
            for m in self._members
            if m.group_id != group_id or m.subject_id not in left
        ]
        self._members += [
            MockMembership(f"m-{s}", group_id, s, "member", datetime.now(UTC))
            for s in came
        ]
        return MembersChange(frozenset(came), frozenset(left))

    async def active_groups(
        self, subject_ids: Collection[str]
    ) -> dict[str, frozenset[str]]:
        return {
            s: frozenset(m.group_id for m in self._members if m.subject_id == s)
            for s in subject_ids
            if s in self.active_subjects
        }


@pytest.fixture
def group_service() -> GroupService:
    return GroupService(
        group_repository=MockGroupRepository(),
        membership_repository=MockMembershipRepository(),
    )


# =============================================================================
# Group Service Tests
# =============================================================================


class TestGroupCRUD:
    @pytest.mark.anyio
    async def test_create_group(self, group_service: GroupService) -> None:
        group = await group_service.create_group("engineering")
        assert group.name == "engineering"
        assert str(UUID(group.id)) == group.id

    @pytest.mark.anyio
    async def test_create_group_with_owner(self, group_service: GroupService) -> None:
        group = await group_service.create_group("engineering", owner_id="user_1")
        # Owner should be a member
        assert await group_service.is_member(group.id, "user_1")
        role = await group_service.get_member_role(group.id, "user_1")
        assert role == GroupRole.OWNER

    @pytest.mark.anyio
    async def test_create_duplicate_group(self, group_service: GroupService) -> None:
        await group_service.create_group("engineering")
        with pytest.raises(GroupAlreadyExistsError):
            await group_service.create_group("engineering")

    @pytest.mark.anyio
    async def test_get_group(self, group_service: GroupService) -> None:
        created = await group_service.create_group("engineering")
        fetched = await group_service.get_group(created.id)
        assert fetched.id == created.id

    @pytest.mark.anyio
    async def test_get_nonexistent_group(self, group_service: GroupService) -> None:
        with pytest.raises(GroupNotFoundError):
            await group_service.get_group("nope")

    @pytest.mark.anyio
    async def test_update_group(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng")
        updated = await group_service.update_group(
            group.id, name="engineering", description="The eng team"
        )
        assert updated.name == "engineering"
        assert updated.description == "The eng team"

    @pytest.mark.anyio
    async def test_update_group_name_conflict(
        self, group_service: GroupService
    ) -> None:
        await group_service.create_group("eng")
        other = await group_service.create_group("ops")
        with pytest.raises(GroupAlreadyExistsError):
            await group_service.update_group(other.id, name="eng")

    @pytest.mark.anyio
    async def test_delete_group(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng", owner_id="user_1")
        await group_service.delete_group(group.id)
        with pytest.raises(GroupNotFoundError):
            await group_service.get_group(group.id)
        # Memberships should be removed too
        memberships = await group_service.list_groups_for_subject("user_1")
        assert len(memberships) == 0

    @pytest.mark.anyio
    async def test_list_groups(self, group_service: GroupService) -> None:
        await group_service.create_group("a")
        await group_service.create_group("b")
        groups = await group_service.list_groups()
        assert len(groups) == 2


class TestMembership:
    @pytest.mark.anyio
    async def test_add_member(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng")
        await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        assert await group_service.is_member(group.id, "user_1")

    @pytest.mark.anyio
    async def test_add_member_idempotent(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng")
        m1 = await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        m2 = await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        assert m1.id == m2.id

    @pytest.mark.anyio
    async def test_add_member_requires_admin(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        await group_service.add_member(
            group.id, "regular_1", role=GroupRole.MEMBER, actor_id=APPLICATION
        )

        # Regular member cannot add others
        with pytest.raises(InsufficientPermissionsError):
            await group_service.add_member(group.id, "user_2", actor_id="regular_1")

        # Owner can
        await group_service.add_member(group.id, "user_2", actor_id="owner_1")
        assert await group_service.is_member(group.id, "user_2")

    @pytest.mark.anyio
    async def test_remove_member(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng")
        await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        await group_service.remove_member(group.id, "user_1", actor_id=APPLICATION)
        assert not await group_service.is_member(group.id, "user_1")

    @pytest.mark.anyio
    async def test_remove_nonmember(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng")
        with pytest.raises(NotAMemberError):
            await group_service.remove_member(group.id, "ghost", actor_id=APPLICATION)

    @pytest.mark.anyio
    async def test_cannot_remove_last_owner(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        with pytest.raises(InsufficientPermissionsError):
            await group_service.remove_member(group.id, "owner_1", actor_id=APPLICATION)

    @pytest.mark.anyio
    async def test_can_remove_owner_if_others_exist(
        self, group_service: GroupService
    ) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        await group_service.add_member(
            group.id, "owner_2", role=GroupRole.OWNER, actor_id=APPLICATION
        )
        await group_service.remove_member(group.id, "owner_1", actor_id=APPLICATION)
        members = await group_service.list_members(group.id)
        assert len(members) == 1

    @pytest.mark.anyio
    async def test_change_role(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        await group_service.change_role(
            group.id, "user_1", GroupRole.ADMIN, actor_id="owner_1"
        )
        role = await group_service.get_member_role(group.id, "user_1")
        assert role == GroupRole.ADMIN

    @pytest.mark.anyio
    async def test_only_owners_can_grant_ownership(
        self, group_service: GroupService
    ) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        await group_service.add_member(
            group.id, "admin_1", role=GroupRole.ADMIN, actor_id=APPLICATION
        )
        await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)

        # Admin cannot grant owner
        with pytest.raises(InsufficientPermissionsError):
            await group_service.change_role(
                group.id, "user_1", GroupRole.OWNER, actor_id="admin_1"
            )

        # Owner can
        await group_service.change_role(
            group.id, "user_1", GroupRole.OWNER, actor_id="owner_1"
        )

    @pytest.mark.anyio
    async def test_list_members(self, group_service: GroupService) -> None:
        group = await group_service.create_group("eng", owner_id="owner_1")
        await group_service.add_member(group.id, "user_1", actor_id=APPLICATION)
        await group_service.add_member(group.id, "user_2", actor_id=APPLICATION)
        members = await group_service.list_members(group.id)
        assert len(members) == 3

    @pytest.mark.anyio
    async def test_list_groups_for_subject(self, group_service: GroupService) -> None:
        eng = await group_service.create_group("eng")
        ops = await group_service.create_group("ops")
        await group_service.add_member(eng.id, "user_1", actor_id=APPLICATION)
        await group_service.add_member(ops.id, "user_1", actor_id=APPLICATION)
        memberships = await group_service.list_groups_for_subject("user_1")
        assert len(memberships) == 2


# =============================================================================
# Groups kept by a directory, or by a rule of the application's
# =============================================================================


@pytest.mark.anyio
class TestManagedGroups:
    async def test_the_keeper_changes_its_group(
        self, group_service: GroupService
    ) -> None:
        group = await group_service.create_group(
            "Sales", managed_by="scim", external_id="x1"
        )

        first = await group_service.set_members(
            group.id, ["ann", "bob"], managed_by="scim"
        )
        second = await group_service.set_members(
            group.id, ["bob", "eve"], managed_by="scim"
        )
        third = await group_service.change_members(
            group.id, add=["ann", "bob"], remove=["eve", "zoe"], managed_by="scim"
        )
        renamed = await group_service.update_group(
            group.id, name="Sellers", managed_by="scim"
        )

        assert first == MembersChange(came=frozenset({"ann", "bob"}))
        assert second == MembersChange(frozenset({"eve"}), frozenset({"ann"}))
        assert third == MembersChange(frozenset({"ann"}), frozenset({"eve"}))
        assert renamed.name == "Sellers"
        members = await group_service.list_members(group.id)
        assert {(m.subject_id, m.role) for m in members} == {
            ("ann", "member"),
            ("bob", "member"),
        }
        await group_service.delete_group(group.id, managed_by="scim")
        assert await group_service.list_groups() == []

    @pytest.mark.parametrize("keeper", [None, "hr"], ids=["administrators", "another"])
    async def test_nobody_else_does(
        self, group_service: GroupService, keeper: str | None
    ) -> None:
        group = await group_service.create_group("Sales", managed_by="scim")
        await group_service.set_members(group.id, ["ann"], managed_by="scim")

        refused: list[Callable[[], Awaitable[Any]]] = [
            lambda: group_service.update_group(group.id, name="X", managed_by=keeper),
            lambda: group_service.delete_group(group.id, managed_by=keeper),
            lambda: group_service.add_member(group.id, "eve", actor_id=APPLICATION),
            lambda: group_service.remove_member(group.id, "ann", actor_id=APPLICATION),
            # Not even oneself: the next sync would put them back.
            lambda: group_service.remove_member(group.id, "ann", actor_id="ann"),
            lambda: group_service.change_role(
                group.id, "ann", GroupRole.OWNER, actor_id=APPLICATION
            ),
            lambda: group_service.set_members(
                group.id, [], managed_by=keeper or "administrators"
            ),
            lambda: group_service.change_members(
                group.id, remove=["ann"], managed_by=keeper or "administrators"
            ),
        ]
        for change in refused:
            with pytest.raises(ManagedGroupError, match="kept by scim"):
                await change()

        assert (await group_service.get_group(group.id)).name == "Sales"
        members = await group_service.list_members(group.id)
        assert [m.subject_id for m in members] == ["ann"]

    async def test_a_directory_doesnt_take_an_administrators_group(
        self, group_service: GroupService
    ) -> None:
        group = await group_service.create_group("Sales", owner_id="ann")

        with pytest.raises(ManagedGroupError, match="kept by administrators"):
            await group_service.set_members(group.id, ["eve"], managed_by="scim")

    async def test_each_keeper_has_its_names(self, group_service: GroupService) -> None:
        await group_service.create_group("Sales")
        kept = await group_service.create_group("Sales", managed_by="scim")
        await group_service.create_group("Sales", managed_by="hr")

        with pytest.raises(GroupAlreadyExistsError):
            await group_service.create_group("Sales", managed_by="scim")
        assert await group_service.get_group_by_name("Sales", managed_by="scim") == kept

    async def test_it_has_no_owner(self, group_service: GroupService) -> None:
        with pytest.raises(GroupError, match="no owner"):
            await group_service.create_group("S", owner_id="ann", managed_by="scim")

    async def test_principals(self) -> None:
        memberships = MockMembershipRepository()
        memberships.active_subjects = {"ann", "bob"}
        service = GroupService(MockGroupRepository(), memberships)
        sales = await service.create_group("Sales", managed_by="scim")
        await service.set_members(sales.id, ["ann", "gone"], managed_by="scim")

        principals = await service.principals_of(["ann", "bob", "gone", "nobody"])

        assert principals == {
            "ann": frozenset({"ann", sales.id}),
            "bob": frozenset({"bob"}),
            "gone": frozenset(),
            "nobody": frozenset(),
        }


# =============================================================================
# Invitation Tests
# =============================================================================


@dataclass
class MockInvitation:
    id: str
    token_hash: str
    email: str
    invited_by: str | None
    group_ids_json: str
    role_names_json: str
    message: str
    status: str
    created_at: datetime
    expires_at: datetime
    accepted_at: datetime | None
    accepted_by: str | None
    organization_id: str | None = None
    as_member: bool = False
    by_application: bool = False


class MockInvitationRepository:
    def __init__(self) -> None:
        self._items: list[MockInvitation] = []

    async def create(self, **data: Any) -> MockInvitation:
        inv = MockInvitation(**data)
        self._items.append(inv)
        return inv

    async def get_by_id(self, invitation_id: str) -> MockInvitation | None:
        for i in self._items:
            if i.id == invitation_id:
                return i
        return None

    async def get_by_hash(self, token_hash: str) -> MockInvitation | None:
        for i in self._items:
            if i.token_hash == token_hash:
                return i
        return None

    async def list_pending_for_email(self, email: str) -> list[MockInvitation]:
        return [
            i
            for i in self._items
            if i.email == email and i.status == InvitationStatus.PENDING.value
        ]

    async def list_pending(self) -> list[MockInvitation]:
        return [i for i in self._items if i.status == InvitationStatus.PENDING.value]

    async def list_pending_for_organization(
        self, organization_id: str
    ) -> list[MockInvitation]:
        return [
            i for i in await self.list_pending() if i.organization_id == organization_id
        ]

    async def list_pending_for_subject(self, subject_id: str) -> list[MockInvitation]:
        """Not asked by these tests: subjects have no address here."""
        raise NotImplementedError

    async def update_obj(self, obj: MockInvitation, **data: Any) -> MockInvitation:
        for k, v in data.items():
            setattr(obj, k, v)
        return obj

    async def settle(self, obj: MockInvitation, status: str) -> bool:
        """One write, checking what is stored: not `obj`, maybe a stale read."""
        stored = next(i for i in self._items if i.id == obj.id)
        if stored.status != InvitationStatus.PENDING.value:
            return False
        stored.status = status
        obj.status = status
        return True

    async def delete(self, obj: MockInvitation) -> None:
        self._items.remove(obj)


class RevokedOnceRead(MockInvitationRepository):
    """Another request revokes the invitation just after this one reads it."""

    async def get_by_hash(self, token_hash: str) -> MockInvitation | None:
        stored = await super().get_by_hash(token_hash)
        if stored is None:
            return None
        read = copy.copy(stored)
        stored.status = InvitationStatus.REVOKED.value
        return read


@pytest.mark.anyio
async def test_an_accept_racing_a_revoke_fails() -> None:
    """The accept used to go through, and overwrite the revoke."""
    service = InvitationService(
        config=InvitationConfig(),
        repository=RevokedOnceRead(),
        token_hash_key="test-secret",
    )
    _, token = await service.create_invitation("bob@example.com")

    with pytest.raises(InvitationAlreadyUsedError):
        await service.accept_invitation(token, accepted_by="bob")


class RenewedOnceRead(MockInvitationRepository):
    """Another request renews the invitation just after this one reads it."""

    def __init__(self, times: int) -> None:
        super().__init__()
        self.times = times

    async def get_by_id(self, invitation_id: str) -> MockInvitation | None:
        stored = await super().get_by_id(invitation_id)
        read = copy.copy(stored)
        if self.times and stored is not None:
            self.times -= 1
            await self.update_obj(stored, token_hash=f"renewed {self.times}")
        return read

    async def settle(self, obj: MockInvitation, status: str) -> bool:
        stored = next(i for i in self._items if i.id == obj.id)
        return stored.token_hash == obj.token_hash and await super().settle(obj, status)


def _renewed_once_read(times: int) -> InvitationService:
    return InvitationService(
        config=InvitationConfig(),
        repository=RenewedOnceRead(times),
        token_hash_key="test-secret",
    )


@pytest.mark.anyio
async def test_a_revoke_racing_a_renewal_revokes_the_renewed_one() -> None:
    service = _renewed_once_read(times=1)
    invitation, _ = await service.create_invitation("bob@example.com")

    await service.revoke_invitation(invitation.id)

    assert await service.list_pending() == []


@pytest.mark.anyio
async def test_a_revoke_of_one_renewed_each_time_says_so() -> None:
    """Its new link works: the revocation didn't do what was asked."""
    service = _renewed_once_read(times=2)
    invitation, _ = await service.create_invitation("bob@example.com")

    with pytest.raises(InvitationError, match="renewed"):
        await service.revoke_invitation(invitation.id)
    assert len(await service.list_pending()) == 1


@pytest.fixture
def invitation_service() -> InvitationService:
    return InvitationService(
        config=InvitationConfig(),
        repository=MockInvitationRepository(),
        token_hash_key="test-secret",
    )


class TestInvitations:
    @pytest.mark.anyio
    async def test_create_invitation(
        self, invitation_service: InvitationService
    ) -> None:
        invitation, token = await invitation_service.create_invitation(
            email="user@example.com",
            invited_by="admin_1",
            group_ids=["grp_1", "grp_2"],
            role_names=["user"],
        )
        assert invitation.email == "user@example.com"
        assert invitation.status == InvitationStatus.PENDING.value
        assert token.startswith("nz_inv_")

    @pytest.mark.anyio
    async def test_an_invitation_names_no_managed_group(self) -> None:
        groups = MockGroupRepository()
        members = GroupService(groups, MockMembershipRepository())
        ours = await members.create_group("Ours")
        theirs = await members.create_group("Theirs", managed_by="scim")
        invitations = InvitationService(
            InvitationConfig(),
            MockInvitationRepository(),
            "secret",
            group_repository=groups,
        )

        with pytest.raises(ManagedGroupError):
            await invitations.create_invitation(
                "bob@example.com", group_ids=[ours.id, theirs.id]
            )
        assert await invitations.list_pending() == []
        await invitations.create_invitation("bob@example.com", group_ids=[ours.id])

    @pytest.mark.anyio
    async def test_email_lowercased(
        self, invitation_service: InvitationService
    ) -> None:
        invitation, _ = await invitation_service.create_invitation(
            email="UPPER@Example.COM",
        )
        assert invitation.email == "upper@example.com"

    @pytest.mark.anyio
    async def test_validate_valid_token(
        self, invitation_service: InvitationService
    ) -> None:
        _, token = await invitation_service.create_invitation(email="u@e.com")
        invitation = await invitation_service.validate_token(token)
        assert invitation.status == InvitationStatus.PENDING.value

    @pytest.mark.anyio
    async def test_validate_unknown_token(
        self, invitation_service: InvitationService
    ) -> None:
        with pytest.raises(InvitationNotFoundError):
            await invitation_service.validate_token("nz_inv_bogus")

    @pytest.mark.anyio
    async def test_accept_invitation(
        self, invitation_service: InvitationService
    ) -> None:
        _, token = await invitation_service.create_invitation(
            email="u@e.com",
            group_ids=["grp_1"],
            role_names=["user"],
        )
        details = await invitation_service.accept_invitation(
            token, accepted_by="user_42"
        )
        assert details.email == "u@e.com"
        assert details.group_ids == ["grp_1"]
        assert details.role_names == ["user"]

    @pytest.mark.anyio
    async def test_accept_twice_fails(
        self, invitation_service: InvitationService
    ) -> None:
        _, token = await invitation_service.create_invitation(email="u@e.com")
        await invitation_service.accept_invitation(token, accepted_by="u1")
        with pytest.raises(InvitationAlreadyUsedError):
            await invitation_service.accept_invitation(token, accepted_by="u2")

    @pytest.mark.anyio
    async def test_decline_invitation(
        self, invitation_service: InvitationService
    ) -> None:
        _, token = await invitation_service.create_invitation(email="u@e.com")
        await invitation_service.decline_invitation(token)

        with pytest.raises(InvitationAlreadyUsedError):
            await invitation_service.validate_token(token)

    @pytest.mark.anyio
    async def test_revoke_invitation(
        self, invitation_service: InvitationService
    ) -> None:
        invitation, _ = await invitation_service.create_invitation(email="u@e.com")
        await invitation_service.revoke_invitation(invitation.id)

        retrieved = await invitation_service.repository.get_by_id(invitation.id)
        assert retrieved is not None
        assert retrieved.status == InvitationStatus.REVOKED.value

    @pytest.mark.anyio
    async def test_expired_invitation(self) -> None:
        service = InvitationService(
            config=InvitationConfig(token_lifetime=timedelta(seconds=-1)),
            repository=MockInvitationRepository(),
            token_hash_key="secret",
        )
        _, token = await service.create_invitation(email="u@e.com")

        with pytest.raises(InvitationExpiredError):
            await service.validate_token(token)

    @pytest.mark.anyio
    async def test_list_pending_for_email(
        self, invitation_service: InvitationService
    ) -> None:
        await invitation_service.create_invitation(email="a@e.com")
        await invitation_service.create_invitation(email="a@e.com")
        await invitation_service.create_invitation(email="b@e.com")

        a_invitations = await invitation_service.list_pending_for_email("a@e.com")
        assert len(a_invitations) == 2


@pytest.mark.anyio
class TestRolesAreGuarded:
    async def _group(self, group_service: GroupService) -> str:
        group = await group_service.create_group("team", owner_id="owner")
        await group_service.add_member(group.id, "member", actor_id=APPLICATION)
        await group_service.add_member(
            group.id, "admin", role=GroupRole.ADMIN, actor_id=APPLICATION
        )
        return group.id

    async def test_a_member_cannot_promote_themselves(
        self, group_service: GroupService
    ) -> None:
        group_id = await self._group(group_service)
        with pytest.raises(InsufficientPermissionsError):
            await group_service.change_role(
                group_id, "member", GroupRole.ADMIN, actor_id="member"
            )

    async def test_an_admin_cannot_touch_an_owner(
        self, group_service: GroupService
    ) -> None:
        group_id = await self._group(group_service)
        with pytest.raises(InsufficientPermissionsError):
            await group_service.change_role(
                group_id, "owner", GroupRole.MEMBER, actor_id="admin"
            )

    async def test_an_admin_cannot_remove_an_owner(
        self, group_service: GroupService
    ) -> None:
        group_id = await self._group(group_service)
        # A second owner, so the last-owner rule isn't what refuses it.
        await group_service.add_member(
            group_id, "owner2", role=GroupRole.OWNER, actor_id=APPLICATION
        )
        with pytest.raises(InsufficientPermissionsError):
            await group_service.remove_member(group_id, "owner", actor_id="admin")
        assert await group_service.get_member_role(group_id, "owner") == GroupRole.OWNER

    async def test_an_owner_removes_another_owner(
        self, group_service: GroupService
    ) -> None:
        group_id = await self._group(group_service)
        await group_service.add_member(
            group_id, "owner2", role=GroupRole.OWNER, actor_id=APPLICATION
        )
        await group_service.remove_member(group_id, "owner2", actor_id="owner")
        assert not await group_service.is_member(group_id, "owner2")

    async def test_an_admin_cannot_add_an_owner(
        self, group_service: GroupService
    ) -> None:
        group_id = await self._group(group_service)
        with pytest.raises(InsufficientPermissionsError):
            await group_service.add_member(
                group_id, "new", role=GroupRole.OWNER, actor_id="admin"
            )

    async def test_the_last_owner_stays(self, group_service: GroupService) -> None:
        group_id = await self._group(group_service)
        with pytest.raises(InsufficientPermissionsError):
            await group_service.change_role(
                group_id, "owner", GroupRole.MEMBER, actor_id="owner"
            )

    async def test_an_admin_manages_members(self, group_service: GroupService) -> None:
        group_id = await self._group(group_service)
        await group_service.change_role(
            group_id, "member", GroupRole.ADMIN, actor_id="admin"
        )
        assert (
            await group_service.get_member_role(group_id, "member") == GroupRole.ADMIN
        )
