"""Scope and policy order in `AuthorizationService.has_permission`."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

import pytest

from neozen.core.authz.models import Role, Scope, ScopeType
from neozen.core.authz.policy import PolicyResult
from neozen.core.authz.services import AuthorizationService, RoleService
from tests.conftest import USES_WHAT_GOES, MockStorage


class StubRoles(RoleService[Any, Any]):
    """The role service, reduced to what the check asks of it: no storage."""

    def __init__(self, by_scope: dict[tuple[Any, Any], list[Role]]) -> None:
        super().__init__(MockStorage(Role), MockStorage(Role))
        self.by_scope = by_scope

    async def get_subject_roles(
        self,
        subject_id: str,
        *,
        scope_type: ScopeType | None = None,
        scope_id: str | None = None,
        include_expired: bool = False,
    ) -> list[Role]:
        return self.by_scope.get((scope_type, scope_id), [])

    async def roles_applying(
        self, subject_id: str, scopes: Collection[Scope], *, lasting: bool = False
    ) -> list[Role]:
        global_roles = self.by_scope.get((ScopeType.GLOBAL, None), [])
        return global_roles + [
            role
            for scope in scopes
            for role in self.by_scope.get((scope.type, scope.id), [])
        ]


def _admin() -> Role:
    return Role(id="r", name="admin", permissions=frozenset(["*:*"]))


def _service(by_scope: dict, **options: Any) -> AuthorizationService:
    return AuthorizationService(StubRoles(by_scope), **options)


class Always:
    def __init__(self, result: PolicyResult) -> None:
        self.result = result

    def evaluate(self, *_: Any, **__: Any) -> PolicyResult:
        return self.result


TEAM_A = (ScopeType.TEAM, "a")
GLOBAL_ADMIN = {(ScopeType.GLOBAL, None): [_admin()]}


@pytest.mark.anyio
class TestScope:
    async def test_a_scoped_role_does_not_apply_globally(self) -> None:
        service = _service({TEAM_A: [_admin()]})
        assert not await service.has_permission("s", "user:delete")

    @USES_WHAT_GOES
    async def test_a_scoped_role_applies_in_its_scope(self) -> None:
        service = _service({TEAM_A: [_admin()]})
        assert await service.has_permission(
            "s", "user:delete", scope_type=TEAM_A[0], scope_id=TEAM_A[1]
        )

    @USES_WHAT_GOES
    async def test_not_in_another_scope(self) -> None:
        service = _service({TEAM_A: [_admin()]})
        assert not await service.has_permission(
            "s", "user:delete", scope_type=TEAM_A[0], scope_id="b"
        )

    async def test_a_scope_without_its_id_is_an_error(self) -> None:
        """Otherwise the team roles of every team would count."""
        service = _service({TEAM_A: [_admin()]})
        with pytest.raises(ValueError, match="scope_id"):
            await service.has_permission("s", "user:delete", scope_type=TEAM_A[0])
        with pytest.raises(ValueError, match="scope_id"):
            await service.require_permission("s", "user:delete", scope_type=TEAM_A[0])

    @USES_WHAT_GOES
    async def test_a_global_role_applies_in_any_scope(self) -> None:
        service = _service({(ScopeType.GLOBAL, None): [_admin()]})
        assert await service.has_permission(
            "s", "user:delete", scope_type=TEAM_A[0], scope_id=TEAM_A[1]
        )


@pytest.mark.anyio
class TestPolicies:
    async def test_a_deny_overrides_a_role(self) -> None:
        service = _service(GLOBAL_ADMIN, policies=[Always(PolicyResult.DENY)])
        assert not await service.has_permission("s", "user:delete")

    async def test_an_allow_needs_no_role(self) -> None:
        service = _service({}, policies=[Always(PolicyResult.ALLOW)])
        assert await service.has_permission("s", "user:delete")

    async def test_abstaining_leaves_it_to_the_roles(self) -> None:
        policies = [Always(PolicyResult.ABSTAIN)]
        assert await _service(GLOBAL_ADMIN, policies=policies).has_permission(
            "s", "user:delete"
        )
        assert not await _service({}, policies=policies).has_permission(
            "s", "user:delete"
        )

    async def test_default_deny_can_be_turned_off(self) -> None:
        assert await _service({}, default_deny=False).has_permission("s", "x:y")
