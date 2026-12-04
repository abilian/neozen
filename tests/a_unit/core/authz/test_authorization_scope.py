"""Scope and policy order in `AuthorizationService.has_permission`."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

import pytest

from neozen.core.authz.decision import Reason, ReasonKind, TokenGrant
from neozen.core.authz.exceptions import PermissionDenied
from neozen.core.authz.models import (
    ANONYMOUS,
    HeldRole,
    Role,
    Scope,
    ScopeType,
    organization,
    resource,
)
from neozen.core.authz.policy import OwnerPolicy, PolicyResult
from neozen.core.authz.services import AuthorizationService, RoleService
from tests.conftest import MockStorage


class StubRoles(RoleService[Any, Any]):
    """The role service, reduced to what the check asks of it: no storage."""

    def __init__(self, by_scope: dict[tuple[Any, Any], list[Role]]) -> None:
        super().__init__(MockStorage(Role), MockStorage(Role))
        self.by_scope = by_scope
        self.asked: list[str] = []

    async def held_applying(
        self, subject_id: str, scopes: Collection[Scope], *, lasting: bool = False
    ) -> list[HeldRole]:
        self.asked.append(subject_id)
        held = [
            HeldRole(role) for role in self.by_scope.get((ScopeType.GLOBAL, None), [])
        ]
        return held + [
            HeldRole(role, scope.type, scope.id, scope.resource_type)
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


class Doc:
    """A resource of a class without `scopes_of`."""

    owner_id = "s"


IN_A = (ScopeType.ORGANIZATION, "a")
GLOBAL_ADMIN = {(ScopeType.GLOBAL, None): [_admin()]}


@pytest.mark.anyio
class TestScope:
    async def test_a_scoped_role_does_not_apply_globally(self) -> None:
        service = _service({IN_A: [_admin()]})
        assert not await service.has_permission("s", "user:delete")

    async def test_a_scoped_role_applies_in_its_scope(self) -> None:
        service = _service({IN_A: [_admin()]})
        assert await service.has_permission(
            "s", "user:delete", scope_type=IN_A[0], scope_id=IN_A[1]
        )

    async def test_not_in_another_scope(self) -> None:
        service = _service({IN_A: [_admin()]})
        assert not await service.has_permission(
            "s", "user:delete", scope_type=IN_A[0], scope_id="b"
        )

    async def test_a_scope_without_its_id_is_an_error(self) -> None:
        """Otherwise the roles in every organization would count."""
        service = _service({IN_A: [_admin()]})
        with pytest.raises(ValueError, match="scope_id"):
            await service.has_permission("s", "user:delete", scope_type=IN_A[0])
        with pytest.raises(ValueError, match="scope_id"):
            await service.require_permission("s", "user:delete", scope_type=IN_A[0])

    async def test_a_global_role_applies_in_any_scope(self) -> None:
        service = _service({(ScopeType.GLOBAL, None): [_admin()]})
        assert await service.has_permission(
            "s", "user:delete", scope_type=IN_A[0], scope_id=IN_A[1]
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

    async def test_the_order_of_policies_changes_nothing(self) -> None:
        allow, deny = Always(PolicyResult.ALLOW), Always(PolicyResult.DENY)
        for policies in ([allow, deny], [deny, allow]):
            service = _service(GLOBAL_ADMIN, policies=policies)
            assert not await service.has_permission("s", "user:delete")


@pytest.mark.anyio
class TestDecision:
    async def test_the_roles_that_grant_it_are_its_reasons(self) -> None:
        service = _service({**GLOBAL_ADMIN, IN_A: [_admin()]})

        decision = await service.decide("s", "user:delete", scopes=[organization("a")])

        assert decision.allowed
        assert set(decision.reasons) == {
            Reason(ReasonKind.ROLE, "admin"),
            Reason(ReasonKind.ROLE, "admin", organization("a")),
        }

    async def test_a_refusal_raises_with_its_decision(self) -> None:
        service = _service(GLOBAL_ADMIN, policies=[Named(PolicyResult.DENY)])

        with pytest.raises(PermissionDenied) as raised:
            await service.require_permission("s", "user:delete")

        assert raised.value.decision is not None
        assert raised.value.decision.reasons == (
            Reason(ReasonKind.POLICY, "blocked users"),
        )
        assert raised.value.decision.denied_by_policy

    async def test_an_anonymous_visitor_holds_no_role(self) -> None:
        """No role is looked up, and a policy may still allow."""
        roles = StubRoles(GLOBAL_ADMIN)
        service = AuthorizationService(roles)

        assert not await service.has_permission(ANONYMOUS, "project:read")
        assert roles.asked == []

        service.add_policy(Always(PolicyResult.ALLOW))
        assert await service.has_permission(ANONYMOUS, "project:read")


class Named(Always):
    name = "blocked users"


WRITER = Role(id="w", name="writer", permissions=frozenset(["issue:write"]))
PROJECT_42 = resource("project", "42")
ON_PROJECT_42 = (ScopeType.RESOURCE, "42")


@pytest.mark.anyio
class TestTokens:
    async def test_a_token_is_used_for_what_its_scopes_grant(self) -> None:
        """Scopes shaped as permissions are permissions; other names aren't."""
        service = _service(GLOBAL_ADMIN)
        token = TokenGrant(frozenset({"issue:*", "reports"}))

        assert await service.has_permission("s", "issue:write", token=token)
        decision = await service.decide("s", "user:delete", token=token)
        assert decision.refused_by_token
        assert str(decision) == (
            "user:delete denied: the token's scopes don't include it"
        )

    async def test_a_token_does_no_more_than_its_holder(self) -> None:
        service = _service({})

        assert not await service.has_permission(
            "s", "issue:write", token=TokenGrant(frozenset({"*:*"}))
        )

    async def test_a_bound_token_uses_the_roles_held_where_it_is_bound(
        self,
    ) -> None:
        token = TokenGrant(frozenset({"issue:write"}), bound=PROJECT_42)
        on_project = _service({ON_PROJECT_42: [WRITER]})
        in_organization = _service({IN_A: [WRITER]})
        both = [PROJECT_42, organization("a")]

        assert await on_project.has_permission(
            "s", "issue:write", scopes=both, token=token
        )
        assert not await in_organization.has_permission(
            "s", "issue:write", scopes=both, token=token
        )

    async def test_a_bound_token_does_nothing_where_no_place_is_named(
        self,
    ) -> None:
        """Not even what its holder may everywhere: a check without scopes
        is about no place, and a resource without `scopes_of` is anywhere."""
        token = TokenGrant(frozenset({"*:*"}), bound=PROJECT_42)
        anywhere = _service(GLOBAL_ADMIN, policies=[OwnerPolicy()])

        assert not await anywhere.has_permission("s", "user:read", token=token)
        assert not await anywhere.has_permission(
            "s", "doc:delete", resource=Doc(), token=token
        )
        assert await anywhere.has_permission("s", "user:read")

    async def test_a_bound_token_reaches_nothing_elsewhere(self) -> None:
        service = _service(GLOBAL_ADMIN)
        token = TokenGrant(frozenset({"*:*"}), bound=PROJECT_42)

        decision = await service.decide(
            "s", "issue:write", scopes=[resource("project", "7")], token=token
        )

        assert str(decision) == (
            "issue:write denied: outside the token's place on project 42"
        )


class Project:
    def __init__(self, project_id: str, organization_id: str) -> None:
        self.id = project_id
        self.organization_id = organization_id


class Issue:
    def __init__(self, project: Project) -> None:
        self.id = "7"
        self.project_id = project.id
        self.organization_id = project.organization_id


class Bug(Issue):
    pass


ISSUE_SCOPES = {
    Issue: lambda issue: [
        resource("issue", issue.id),
        resource("project", issue.project_id),
        organization(issue.organization_id),
    ]
}
COMMITTER = Role(id="c", name="committer", permissions=frozenset(["issue:*"]))
ON_42 = {(ScopeType.RESOURCE, "42"): [COMMITTER]}


@pytest.mark.anyio
class TestScopesOf:
    async def test_a_role_on_the_project_applies_to_its_issues(self) -> None:
        service = _service(ON_42, scopes_of=ISSUE_SCOPES)

        assert await service.has_permission(
            "s", "issue:close", resource=Issue(Project("42", "a"))
        )
        assert not await service.has_permission(
            "s", "issue:close", resource=Issue(Project("43", "a"))
        )

    async def test_a_subclass_has_its_bases_scopes(self) -> None:
        service = _service(ON_42, scopes_of=ISSUE_SCOPES)

        assert await service.has_permission(
            "s", "issue:close", resource=Bug(Project("42", "a"))
        )

    async def test_scopes_given_win(self) -> None:
        service = _service(ON_42, scopes_of=ISSUE_SCOPES)

        assert not await service.has_permission(
            "s",
            "issue:close",
            resource=Issue(Project("42", "a")),
            scopes=[organization("a")],
        )

    async def test_an_undeclared_class_counts_global_roles_only(self) -> None:
        service = _service(ON_42, scopes_of=ISSUE_SCOPES)

        assert not await service.has_permission(
            "s", "issue:close", resource=Project("42", "a")
        )
