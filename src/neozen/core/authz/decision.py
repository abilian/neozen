"""One decision, over facts already gathered.

`decide` is pure and sync: the roles a subject holds and the policies come
in, a `Decision` with its reasons comes out. `AuthorizationService`, the
guards of the framework extensions and an application that keeps roles in
its own tables all decide through it, so they can't answer differently.
"""

from __future__ import annotations

import typing
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from neozen.core.authz.models import (
    GrantedScopes,
    HeldRole,
    Permission,
    Principal,
    Scope,
    ScopeType,
)
from neozen.core.authz.policy import NamedPolicy, Policy, PolicyResult


class ReasonKind(StrEnum):
    """What made a decision."""

    POLICY = "policy"  # A policy allowed, or denied
    ROLE = "role"  # A role held granted the permission
    DEFAULT = "default"  # Nothing did: the default applied


@dataclass(frozen=True)
class Reason:
    """One thing a decision rests on.

    Attributes:
        kind: A policy, a role, or the default
        name: The policy's name, or the role's
        scope: Where the role applies; None for everywhere
        group_id: The group the role is held through, if any
    """

    kind: ReasonKind
    name: str
    scope: Scope | None = None
    group_id: str | None = None

    def __str__(self) -> str:
        if self.kind == ReasonKind.DEFAULT:
            return "no role or policy grants it"
        text = f"{self.kind} {self.name}"
        if self.scope is not None:
            kind = self.scope.resource_type or self.scope.type
            text += f" on {kind} {self.scope.id}"
        if self.group_id is not None:
            text += f" through group {self.group_id}"
        return text


@dataclass(frozen=True)
class Decision:
    """Whether a permission is granted, and why.

    Attributes:
        allowed: The answer
        permission: The permission asked
        reasons: What allowed it, or what forbade it: the policies that
            denied, or else those that allowed and the roles that grant it,
            or else the default
    """

    allowed: bool
    permission: str
    reasons: tuple[Reason, ...]

    @property
    def denied_by_policy(self) -> bool:
        """Refused because a policy denied, not for want of a grant."""
        return not self.allowed and any(
            r.kind == ReasonKind.POLICY for r in self.reasons
        )

    def __str__(self) -> str:
        verdict = "allowed" if self.allowed else "denied"
        why = "; ".join(str(r) for r in self.reasons)
        return f"{self.permission} {verdict}: {why}"


def decide(
    held: Iterable[HeldRole],
    policies: Iterable[Policy],
    subject_id: Principal,
    permission: str,
    resource: typing.Any | None = None,
    context: Mapping[str, typing.Any] | None = None,
    *,
    default_deny: bool = True,
) -> Decision:
    """Whether `subject_id` may do `permission`, from what it holds.

    Every policy is asked. Any DENY wins; otherwise any ALLOW, from a policy
    or a role; otherwise the default. The order of `held` and `policies`
    changes nothing.

    Args:
        held: The roles in force that apply here: global ones, and those in
            the scopes of the action. Expired ones are the caller's to leave
            out.
        policies: The policies to ask
        subject_id: The subject, or `ANONYMOUS`
        permission: The permission asked, as ``resource:action[:scope]``
        resource: The resource acted on, for the policies
        context: Anything else the policies read
        default_deny: Refuse what nothing grants (the default), or allow it

    Raises:
        ValueError: A permission that isn't one
    """
    required = Permission.parse(permission)
    asked = dict(context) if context is not None else None
    denied: list[Reason] = []
    allowed: list[Reason] = []
    for policy in policies:
        result = policy.evaluate(subject_id, permission, resource, asked)
        if result == PolicyResult.ABSTAIN:
            continue
        reason = Reason(ReasonKind.POLICY, _name(policy))
        (denied if result == PolicyResult.DENY else allowed).append(reason)
    if denied:
        return Decision(allowed=False, permission=permission, reasons=tuple(denied))
    allowed += [
        Reason(ReasonKind.ROLE, h.role.name, h.scope, h.group_id)
        for h in held
        if h.role.has_permission(required)
    ]
    if allowed:
        return Decision(allowed=True, permission=permission, reasons=tuple(allowed))
    return Decision(
        allowed=not default_deny,
        permission=permission,
        reasons=(Reason(ReasonKind.DEFAULT, "default"),),
    )


def in_scopes(held: Iterable[HeldRole], scopes: Iterable[Scope]) -> list[HeldRole]:
    """The roles that apply in `scopes`: the global ones, and those given in
    one of them. For checking many rows after reading the roles once
    (`RoleService.held_roles`)."""
    places = frozenset(scopes)
    return [h for h in held if h.scope is None or h.scope in places]


def granting(
    held: Iterable[HeldRole], permission: str, resource_type: str | None = None
) -> GrantedScopes:
    """Where the roles held give `permission`: everywhere, in which
    organizations, on which resources of `resource_type`.

    The roles' half of a list's filter; `permitted` in
    `neozen.storage.sqlalchemy` adds the policies'. Policies aren't read
    here, as they look at one resource at a time.
    """
    required = Permission.parse(permission)
    granted = [h for h in held if h.role.has_permission(required)]
    return GrantedScopes(
        everywhere=any(h.scope_type == ScopeType.GLOBAL for h in granted),
        organizations=frozenset(
            h.scope_id
            for h in granted
            if h.scope_type == ScopeType.ORGANIZATION and h.scope_id is not None
        ),
        resources=frozenset(
            h.scope_id
            for h in granted
            if h.scope_type == ScopeType.RESOURCE
            and h.scope_id is not None
            and h.resource_type == resource_type
        ),
    )


def _name(policy: Policy) -> str:
    return policy.name if isinstance(policy, NamedPolicy) else type(policy).__name__


__all__ = ["Decision", "Reason", "ReasonKind", "decide", "granting", "in_scopes"]
