"""Policy system for flexible authorization.

Policies provide code-based authorization logic for cases where
simple RBAC is insufficient. Policies can:
- Explicitly allow an action
- Explicitly deny an action
- Abstain (let other policies decide)
"""

from __future__ import annotations

import typing
from collections.abc import Collection
from dataclasses import dataclass
from enum import Enum

from neozen.core.authz.models import Permission

if typing.TYPE_CHECKING:
    from neozen.core.authz.models import Principal


class PolicyResult(Enum):
    """Result of a policy evaluation."""

    ALLOW = "allow"  # Explicitly allow the action
    DENY = "deny"  # Explicitly deny the action
    ABSTAIN = "abstain"  # No opinion, let other policies decide


@typing.runtime_checkable
class Policy(typing.Protocol):
    """Protocol for authorization policies.

    Every policy is asked, in no particular order: a DENY wins over any
    ALLOW, and an ALLOW over the roles' silence. If all abstain and no role
    grants the permission, the default is DENY.

    A policy with a `name` (`NamedPolicy`) is named so in a decision's
    reasons; another by its class.
    """

    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        """Evaluate whether the action is allowed.

        Args:
            subject_id: The subject attempting the action, or `ANONYMOUS`
            action: The action being attempted (permission string)
            resource: The resource being accessed (if applicable)
            context: Additional context for the decision

        Returns:
            PolicyResult indicating whether to allow, deny, or abstain
        """
        ...


@typing.runtime_checkable
class NamedPolicy(typing.Protocol):
    """A policy that names itself in a decision's reasons."""

    @property
    def name(self) -> str: ...


@dataclass
class PolicyChain:
    """The policies an authorization asks, in no particular order.

    Any DENY wins; otherwise any ALLOW; otherwise they abstain. The order of
    `policies` and of `add_policy` changes nothing.
    """

    policies: list[Policy]
    default_deny: bool = True

    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        """Evaluate all the policies.

        Args:
            subject_id: The subject attempting the action
            action: The action being attempted
            resource: The resource being accessed
            context: Additional context for the decision

        Returns:
            ALLOW if any policy allows, DENY if any denies or default
        """
        decided = self.decide(subject_id, action, resource, context)
        if decided != PolicyResult.ABSTAIN:
            return decided
        return PolicyResult.DENY if self.default_deny else PolicyResult.ALLOW

    def decide(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        """DENY if any policy denies, else ALLOW if any allows, else ABSTAIN."""
        results = {
            policy.evaluate(subject_id, action, resource, context)
            for policy in self.policies
        }
        for result in (PolicyResult.DENY, PolicyResult.ALLOW):
            if result in results:
                return result
        return PolicyResult.ABSTAIN

    def add_policy(self, policy: Policy) -> None:
        """Add a policy to the chain."""
        self.policies.append(policy)


class OwnerPolicy:
    """Allow the subject that an attribute of the resource names.

    The owner (`owner_id`, by default), or the author or the assignee of an
    issue: one policy for each, which combine without order. The ids are
    compared as text, so a UUID attribute names the subject of that id. An
    anonymous visitor owns nothing.

    Example:
        OwnerPolicy(owner_attribute="assignee_id", allowed_actions={"issue:*"})
    """

    def __init__(
        self,
        *,
        owner_attribute: str = "owner_id",
        allowed_actions: Collection[str] | None = None,
    ) -> None:
        """Initialize the owner policy.

        Args:
            owner_attribute: The attribute naming the subject
            allowed_actions: The permissions it allows, with wildcards as a
                role's (``issue:*``); None for all

        Raises:
            ValueError: An action that isn't a permission
        """
        self.owner_attribute = owner_attribute
        self.allowed_actions = (
            None
            if allowed_actions is None
            else tuple(Permission.parse(a) for a in allowed_actions)
        )

    @property
    def name(self) -> str:
        """How a decision's reasons name it."""
        return f"OwnerPolicy({self.owner_attribute})"

    def applies_to(self, permission: Permission) -> bool:
        """Whether it allows `permission` at all, to its subject."""
        return self.allowed_actions is None or any(
            a.matches(permission) for a in self.allowed_actions
        )

    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        """ALLOW if the resource's attribute names the subject, else ABSTAIN."""
        if resource is None or not isinstance(subject_id, str):
            return PolicyResult.ABSTAIN
        if self.allowed_actions is not None and not self.applies_to(
            Permission.parse(action)
        ):
            return PolicyResult.ABSTAIN
        owner_id = getattr(resource, self.owner_attribute, None)
        if owner_id is not None and str(owner_id) == subject_id:
            return PolicyResult.ALLOW
        return PolicyResult.ABSTAIN
