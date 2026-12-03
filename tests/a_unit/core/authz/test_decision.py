"""`decide`: one decision over the roles held and the policies, with reasons."""

from __future__ import annotations

import typing

import pytest

from neozen.core.authz import (
    ANONYMOUS,
    Decision,
    HeldRole,
    OwnerPolicy,
    PolicyResult,
    Principal,
    Reason,
    ReasonKind,
    Role,
    ScopeType,
    decide,
    resource,
)

COMMITTER = Role(id="c", name="committer", permissions=frozenset(["repo:push"]))
READER = Role(id="r", name="reader", permissions=frozenset(["repo:read"]))


class Fixed:
    def __init__(self, result: PolicyResult, name: str) -> None:
        self.result = result
        self.name = name

    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        return self.result


def on_project(role: Role, project: str, group_id: str | None = None) -> HeldRole:
    return HeldRole(role, ScopeType.RESOURCE, project, "project", group_id=group_id)


def test_a_role_held_through_a_group_names_the_group() -> None:
    decision = decide([on_project(COMMITTER, "42", "packagers")], [], "u", "repo:push")

    assert decision == Decision(
        allowed=True,
        permission="repo:push",
        reasons=(
            Reason(
                ReasonKind.ROLE, "committer", resource("project", "42"), "packagers"
            ),
        ),
    )
    assert str(decision) == (
        "repo:push allowed: role committer on project 42 through group packagers"
    )


def test_only_the_roles_that_grant_it_are_reasons() -> None:
    held = [HeldRole(READER), on_project(COMMITTER, "42")]

    decision = decide(held, [], "u", "repo:push")

    assert [r.name for r in decision.reasons] == ["committer"]


def test_a_deny_names_only_the_policies_that_denied() -> None:
    policies = [
        Fixed(PolicyResult.ALLOW, "owner"),
        Fixed(PolicyResult.DENY, "blocked users"),
        Fixed(PolicyResult.ABSTAIN, "office hours"),
    ]

    decision = decide([HeldRole(COMMITTER)], policies, "u", "repo:push")

    assert not decision.allowed
    assert decision.denied_by_policy
    assert decision.reasons == (Reason(ReasonKind.POLICY, "blocked users"),)


def test_an_allowing_policy_and_a_granting_role_are_both_reasons() -> None:
    decision = decide(
        [HeldRole(COMMITTER)], [Fixed(PolicyResult.ALLOW, "owner")], "u", "repo:push"
    )

    assert [r.kind for r in decision.reasons] == [ReasonKind.POLICY, ReasonKind.ROLE]


def test_a_policy_without_a_name_is_named_by_its_class() -> None:
    class Repo:
        owner_id = "u"

    class Blocked:
        def evaluate(
            self,
            subject_id: Principal,
            action: str,
            resource: typing.Any | None = None,
            context: dict[str, typing.Any] | None = None,
        ) -> PolicyResult:
            return PolicyResult.DENY

    allowed = decide([], [OwnerPolicy()], "u", "repo:push", Repo())
    denied = decide([], [Blocked()], "u", "repo:push")

    assert allowed.reasons == (Reason(ReasonKind.POLICY, "OwnerPolicy(owner_id)"),)
    assert denied.reasons == (Reason(ReasonKind.POLICY, "Blocked"),)


@pytest.mark.parametrize(("default_deny", "allowed"), [(True, False), (False, True)])
def test_when_nothing_grants_it_the_default_answers(
    *, default_deny: bool, allowed: bool
) -> None:
    decision = decide(
        [HeldRole(READER)], [], "u", "repo:push", default_deny=default_deny
    )

    assert decision.allowed is allowed
    assert not decision.denied_by_policy
    assert decision.reasons == (Reason(ReasonKind.DEFAULT, "default"),)
    assert str(decision).endswith("no role or policy grants it")


def test_an_anonymous_visitor_is_decided_by_the_policies() -> None:
    public = Fixed(PolicyResult.ALLOW, "public projects")

    assert decide([], [public], ANONYMOUS, "project:read").allowed
    assert not decide([], [], ANONYMOUS, "project:read").allowed


def test_a_permission_that_is_none_is_an_error() -> None:
    with pytest.raises(ValueError, match="Invalid permission"):
        decide([], [], "u", "push")
