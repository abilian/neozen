"""Unit tests for authorization module."""

from __future__ import annotations

import typing
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from neozen.core.authz.models import (
    ANONYMOUS,
    BUILTIN_ROLES,
    Permission,
    Principal,
    Role,
    RoleAssignment,
    ScopeType,
)
from neozen.core.authz.policy import (
    OwnerPolicy,
    PolicyChain,
    PolicyResult,
)


class TestPermission:
    """Tests for Permission model."""

    def test_parse_simple(self) -> None:
        """Test parsing a simple permission string."""
        perm = Permission.parse("user:read")
        assert perm.resource == "user"
        assert perm.action == "read"
        assert perm.scope is None

    def test_parse_with_scope(self) -> None:
        """Test parsing a permission string with scope."""
        perm = Permission.parse("user:read:own")
        assert perm.resource == "user"
        assert perm.action == "read"
        assert perm.scope == "own"

    def test_parse_wildcard_resource(self) -> None:
        """Test parsing a permission with wildcard resource."""
        perm = Permission.parse("*:read")
        assert perm.resource == "*"
        assert perm.action == "read"

    def test_parse_wildcard_action(self) -> None:
        """Test parsing a permission with wildcard action."""
        perm = Permission.parse("user:*")
        assert perm.resource == "user"
        assert perm.action == "*"

    def test_parse_superuser(self) -> None:
        """Test parsing the superuser permission."""
        perm = Permission.parse("*:*")
        assert perm.resource == "*"
        assert perm.action == "*"

    def test_parse_invalid_format(self) -> None:
        """Test parsing an invalid permission string."""
        with pytest.raises(ValueError, match="Invalid permission format"):
            Permission.parse("invalid")

    def test_parse_invalid_characters(self) -> None:
        """Test parsing a permission with invalid characters."""
        # The regex allows lowercase and underscores only
        # But actually the current regex converts to lowercase first
        # So let's test truly invalid format
        with pytest.raises(ValueError, match="Invalid permission format"):
            Permission.parse("user@read")  # @ not allowed

    def test_str_without_scope(self) -> None:
        """Test string representation without scope."""
        perm = Permission(resource="user", action="read")
        assert str(perm) == "user:read"

    def test_str_with_scope(self) -> None:
        """Test string representation with scope."""
        perm = Permission(resource="user", action="read", scope="own")
        assert str(perm) == "user:read:own"

    def test_matches_exact(self) -> None:
        """Test exact permission matching."""
        perm = Permission.parse("user:read")
        required = Permission.parse("user:read")
        assert perm.matches(required) is True

    def test_matches_different_resource(self) -> None:
        """Test non-matching resources."""
        perm = Permission.parse("user:read")
        required = Permission.parse("post:read")
        assert perm.matches(required) is False

    def test_matches_different_action(self) -> None:
        """Test non-matching actions."""
        perm = Permission.parse("user:read")
        required = Permission.parse("user:write")
        assert perm.matches(required) is False

    def test_matches_wildcard_resource(self) -> None:
        """Test wildcard resource matching."""
        perm = Permission.parse("*:read")
        required = Permission.parse("user:read")
        assert perm.matches(required) is True

    def test_matches_wildcard_action(self) -> None:
        """Test wildcard action matching."""
        perm = Permission.parse("user:*")
        required = Permission.parse("user:read")
        assert perm.matches(required) is True
        required2 = Permission.parse("user:delete")
        assert perm.matches(required2) is True

    def test_matches_superuser(self) -> None:
        """Test superuser permission matches everything."""
        perm = Permission.parse("*:*")
        assert perm.matches(Permission.parse("user:read")) is True
        assert perm.matches(Permission.parse("post:delete")) is True
        assert perm.matches(Permission.parse("admin:manage")) is True

    def test_matches_scope_granted_no_scope_required(self) -> None:
        """Test permission with scope grants permission without scope."""
        perm = Permission.parse("user:read:own")
        required = Permission.parse("user:read")
        # Permission with scope DOES NOT match requirement without scope
        # because "own" is more restrictive
        assert perm.matches(required) is False

    def test_matches_no_scope_grants_any_scope(self) -> None:
        """Test permission without scope grants permission with any scope."""
        perm = Permission.parse("user:read")
        required = Permission.parse("user:read:own")
        # Permission without scope matches any scope (more permissive)
        assert perm.matches(required) is True

    def test_matches_scope_must_match(self) -> None:
        """Test scope must match when both have scopes."""
        perm = Permission.parse("user:read:own")
        required = Permission.parse("user:read:own")
        assert perm.matches(required) is True

        required2 = Permission.parse("user:read:team")
        assert perm.matches(required2) is False


class TestRole:
    """Tests for Role model."""

    def test_has_permission_exact(self) -> None:
        """Test role has exact permission."""
        role = Role(
            id="test",
            name="test_role",
            permissions=frozenset(["user:read", "user:write"]),
        )
        assert role.has_permission("user:read") is True
        assert role.has_permission("user:write") is True
        assert role.has_permission("user:delete") is False

    def test_has_permission_wildcard(self) -> None:
        """Test role with wildcard permission."""
        role = Role(
            id="admin",
            name="admin",
            permissions=frozenset(["user:*"]),
        )
        assert role.has_permission("user:read") is True
        assert role.has_permission("user:write") is True
        assert role.has_permission("user:delete") is True
        assert role.has_permission("post:read") is False

    def test_has_permission_superuser(self) -> None:
        """Test superuser role has all permissions."""
        role = Role(
            id="superuser",
            name="superuser",
            permissions=frozenset(["*:*"]),
        )
        assert role.has_permission("user:read") is True
        assert role.has_permission("post:delete") is True
        assert role.has_permission("admin:manage") is True

    def test_has_permission_with_permission_object(self) -> None:
        """Test has_permission with Permission object."""
        role = Role(
            id="test",
            name="test_role",
            permissions=frozenset(["user:read"]),
        )
        perm = Permission.parse("user:read")
        assert role.has_permission(perm) is True


class TestRoleAssignment:
    """Tests for RoleAssignment model."""

    def test_not_expired_no_expiry(self) -> None:
        """Test assignment without expiry is not expired."""
        assignment = RoleAssignment(
            id="test",
            subject_id="user123",
            role_id="admin",
            expires_at=None,
        )
        assert assignment.is_expired() is False
        assert assignment.is_valid() is True

    def test_not_expired_future_expiry(self) -> None:
        """Test assignment with future expiry is not expired."""
        future = datetime.now(UTC) + timedelta(hours=1)
        assignment = RoleAssignment(
            id="test",
            subject_id="user123",
            role_id="admin",
            expires_at=future,
        )
        assert assignment.is_expired() is False
        assert assignment.is_valid() is True

    def test_expired_past_expiry(self) -> None:
        """Test assignment with past expiry is expired."""
        past = datetime.now(UTC) - timedelta(hours=1)
        assignment = RoleAssignment(
            id="test",
            subject_id="user123",
            role_id="admin",
            expires_at=past,
        )
        assert assignment.is_expired() is True
        assert assignment.is_valid() is False

    def test_scope_types(self) -> None:
        """Test different scope types."""
        global_assignment = RoleAssignment(
            id="1",
            subject_id="user123",
            role_id="admin",
            scope_type=ScopeType.GLOBAL,
        )
        assert global_assignment.scope_type == ScopeType.GLOBAL

        scoped_assignment = RoleAssignment(
            id="2",
            subject_id="user123",
            role_id="editor",
            scope_type=ScopeType.ORGANIZATION,
            scope_id="org_456",
        )
        assert scoped_assignment.scope_type == ScopeType.ORGANIZATION
        assert scoped_assignment.scope_id == "org_456"


class TestBuiltinRoles:
    """Tests for built-in roles."""

    def test_superuser_role(self) -> None:
        """Test superuser role has all permissions."""
        superuser = BUILTIN_ROLES["superuser"]
        assert superuser.name == "superuser"
        assert superuser.is_system is True
        assert superuser.has_permission("anything:here") is True

    def test_admin_role(self) -> None:
        """Test admin role permissions."""
        admin = BUILTIN_ROLES["admin"]
        assert admin.name == "admin"
        assert admin.is_system is True
        assert admin.has_permission("user:read") is True
        assert admin.has_permission("user:delete") is True
        assert admin.has_permission("role:manage") is True

    def test_user_role(self) -> None:
        """Test user role permissions."""
        user = BUILTIN_ROLES["user"]
        assert user.name == "user"
        assert user.is_system is True
        assert user.has_permission("user:read:own") is True
        assert user.has_permission("user:update:own") is True
        # User role should not have admin permissions
        assert user.has_permission("user:delete") is False


class TestPolicyResult:
    """Tests for PolicyResult enum."""

    def test_policy_result_values(self) -> None:
        """Test policy result enum values."""
        assert PolicyResult.ALLOW.value == "allow"
        assert PolicyResult.DENY.value == "deny"
        assert PolicyResult.ABSTAIN.value == "abstain"


class TestOwnerPolicy:
    """Tests for OwnerPolicy."""

    def test_owner_can_access(self) -> None:
        """Test owner can access their resource."""

        class Resource:
            def __init__(self, owner_id: str) -> None:
                self.owner_id = owner_id

        policy = OwnerPolicy(owner_attribute="owner_id")
        resource = Resource(owner_id="user123")

        result = policy.evaluate(
            subject_id="user123",
            action="read",
            resource=resource,
        )
        assert result == PolicyResult.ALLOW

    def test_non_owner_abstains(self) -> None:
        """Test non-owner gets abstain result."""

        class Resource:
            def __init__(self, owner_id: str) -> None:
                self.owner_id = owner_id

        policy = OwnerPolicy(owner_attribute="owner_id")
        resource = Resource(owner_id="user456")

        result = policy.evaluate(
            subject_id="user123",
            action="read",
            resource=resource,
        )
        assert result == PolicyResult.ABSTAIN

    def test_no_resource_abstains(self) -> None:
        """Test evaluation abstains when no resource provided."""
        policy = OwnerPolicy(owner_attribute="owner_id")

        result = policy.evaluate(
            subject_id="user123",
            action="read",
            resource=None,
        )
        assert result == PolicyResult.ABSTAIN

    def test_custom_actions(self) -> None:
        """The policy applies to its actions only, which are permissions."""

        class Resource:
            def __init__(self, owner_id: str) -> None:
                self.owner_id = owner_id

        policy = OwnerPolicy(
            owner_attribute="owner_id", allowed_actions={"doc:read", "doc:update"}
        )
        resource = Resource(owner_id="user123")

        assert policy.evaluate("user123", "doc:read", resource) == PolicyResult.ALLOW
        assert policy.evaluate("user123", "doc:delete", resource) == (
            PolicyResult.ABSTAIN
        )

    def test_actions_take_wildcards(self) -> None:
        """`issue:*` covers every action on issues, and no other resource."""

        class Issue:
            assignee_id = "u1"

        policy = OwnerPolicy(owner_attribute="assignee_id", allowed_actions={"issue:*"})

        assert policy.evaluate("u1", "issue:close", Issue()) == PolicyResult.ALLOW
        assert policy.evaluate("u1", "project:delete", Issue()) == (
            PolicyResult.ABSTAIN
        )

    def test_an_action_that_is_no_permission_is_refused(self) -> None:
        with pytest.raises(ValueError, match="Invalid permission"):
            OwnerPolicy(allowed_actions={"read"})

    def test_ids_are_compared_as_text(self) -> None:
        """A UUID attribute names the subject whose id is its text."""
        owner = uuid.uuid4()

        class Resource:
            owner_id = owner

        policy = OwnerPolicy()

        assert policy.evaluate(str(owner), "doc:read", Resource()) == (
            PolicyResult.ALLOW
        )

    def test_an_anonymous_visitor_owns_nothing(self) -> None:
        class Resource:
            owner_id = "anonymous"

        assert OwnerPolicy().evaluate(ANONYMOUS, "doc:read", Resource()) == (
            PolicyResult.ABSTAIN
        )

    def test_its_name_says_the_attribute(self) -> None:
        assert OwnerPolicy(owner_attribute="author_id").name == (
            "OwnerPolicy(author_id)"
        )


class Fixed:
    """A policy that always answers the same."""

    def __init__(self, result: PolicyResult) -> None:
        self.result = result

    def evaluate(
        self,
        subject_id: Principal,
        action: str,
        resource: typing.Any | None = None,
        context: dict[str, typing.Any] | None = None,
    ) -> PolicyResult:
        return self.result


ALLOW, DENY, ABSTAIN = PolicyResult.ALLOW, PolicyResult.DENY, PolicyResult.ABSTAIN


class TestPolicyChain:
    """Any DENY wins, then any ALLOW, whatever the order."""

    @pytest.mark.parametrize(
        ("results", "expected"),
        [
            ((ALLOW, DENY), DENY),
            ((DENY, ALLOW), DENY),
            ((ABSTAIN, ALLOW), ALLOW),
            ((ALLOW, ABSTAIN), ALLOW),
            ((ABSTAIN, DENY, ALLOW), DENY),
            ((ABSTAIN,), ABSTAIN),
            ((), ABSTAIN),
        ],
    )
    def test_decide(
        self, results: tuple[PolicyResult, ...], expected: PolicyResult
    ) -> None:
        chain = PolicyChain(policies=[Fixed(r) for r in results])

        assert chain.decide("test", "doc:read") == expected

    @pytest.mark.parametrize(
        ("default_deny", "expected"), [(True, DENY), (False, ALLOW)]
    )
    def test_default_when_all_abstain(
        self, *, default_deny: bool, expected: PolicyResult
    ) -> None:
        chain = PolicyChain(policies=[Fixed(ABSTAIN)], default_deny=default_deny)

        assert chain.evaluate("test", "doc:read") == expected

    def test_add_policy(self) -> None:
        chain = PolicyChain(policies=[])

        chain.add_policy(Fixed(DENY))

        assert chain.decide("test", "doc:read") == DENY
