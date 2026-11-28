"""Integration tests for SQLAlchemy service factories.

Tests for SessionServiceFactory, RoleServiceFactory, create_subject_loader,
and get_subject_roles from neozen.storage.sqlalchemy.factories.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from neozen.core.authz.models import ScopeType
from neozen.core.security import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import RateLimitEntry
from neozen.core.session.service import SessionService
from neozen.core.verification.email import (
    EmailVerificationService,
    VerificationCooldownError,
)
from neozen.storage.sqlalchemy import (
    RoleServiceFactory,
    SessionServiceFactory,
    create_subject_loader,
    get_subject_roles,
    role_service,
)
from neozen.storage.sqlalchemy.models import Session, Subject
from neozen.storage.sqlalchemy.repositories import (
    EmailVerificationTokenRepository,
    RoleRepository,
    SessionRepository,
    SubjectRepository,
)
from neozen.storage.sqlalchemy.security_models import LoginAttempt, RateLimitLock
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyRateLimitStore
from tests.conftest import USES_WHAT_GOES

# Seconds between the test's clock and the service's.
SLACK = timedelta(seconds=5)


@pytest.fixture
async def subject_id(session_factory: async_sessionmaker) -> str:
    """Create a test subject and return its ID."""
    subject_id = f"user_{secrets.token_hex(8)}"
    async with session_factory() as session:
        repo = SubjectRepository(session=session)
        await repo.create(
            id=subject_id,
            email=f"{subject_id}@test.com",
            hashed_password="hashed_pw",
            is_active=True,
            is_verified=False,
        )
        await session.commit()
    return subject_id


@pytest.fixture
async def roles_created(session_factory: async_sessionmaker) -> list[str]:
    """Create test roles and return their names."""
    role_names = ["admin", "user", "moderator"]
    async with session_factory() as session:
        repo = RoleRepository(session=session)
        for name in role_names:
            await repo.create(
                id=f"role_{name}",
                name=name,
                description=f"{name} role",
            )
        await session.commit()
    return role_names


# =============================================================================
# SessionServiceFactory Tests
# =============================================================================


@pytest.mark.anyio
class TestSessionServiceFactory:
    """Tests for SessionServiceFactory."""

    async def test_create_session_returns_token(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """create_session should return a session token."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")

        token = await service.create_session(subject_id)

        assert token is not None
        assert isinstance(token, str)
        assert len(token) > 0

    async def test_create_session_with_metadata(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """create_session should store IP and user agent."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")

        token = await service.create_session(
            subject_id,
            ip_address="192.168.1.1",
            user_agent="Test Browser/1.0",
        )

        # Validate the session to check metadata was stored
        session = await service.validate_session(token)
        assert session is not None
        assert session.ip_address == "192.168.1.1"
        assert session.user_agent == "Test Browser/1.0"

    async def test_validate_session_returns_session_for_valid_token(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """validate_session should return session for valid token."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")
        token = await service.create_session(subject_id)

        session = await service.validate_session(token)

        assert session is not None
        assert session.subject_id == subject_id

    async def test_validate_session_returns_none_for_invalid_token(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,  # noqa: ARG002
    ) -> None:
        """validate_session should return None for invalid token."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")

        session = await service.validate_session("invalid-token")

        assert session is None

    async def test_validate_session_updates_activity(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """validate_session should update last_activity_at when update_activity=True."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")
        token = await service.create_session(subject_id)

        # Get initial activity time
        session1 = await service.validate_session(token, update_activity=False)
        assert session1 is not None
        initial_activity = session1.last_activity_at

        # Validate again with update
        session2 = await service.validate_session(token, update_activity=True)

        # Activity should be updated (or at least not earlier)
        assert session2 is not None
        assert session2.last_activity_at >= initial_activity

    async def test_revoke_session_by_token(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """revoke_session_by_token should invalidate the session."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")
        token = await service.create_session(subject_id)

        # Verify session is valid
        session = await service.validate_session(token)
        assert session is not None

        # Revoke
        await service.revoke_session_by_token(token)

        # Session should now be invalid
        session = await service.validate_session(token)
        assert session is None

    async def test_multiple_sessions_per_subject(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """A subject can have multiple active sessions."""
        service = SessionServiceFactory(session_factory, secret_key="test-secret")

        token1 = await service.create_session(subject_id)
        token2 = await service.create_session(subject_id)

        # Both should be valid
        session1 = await service.validate_session(token1)
        session2 = await service.validate_session(token2)

        assert session1 is not None
        assert session2 is not None
        assert token1 != token2

    async def test_one_session_per_subject_ends_the_previous_one(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        service = SessionServiceFactory(
            session_factory, secret_key="test-secret", max_sessions_per_subject=1
        )

        first = await service.create_session(subject_id)
        second = await service.create_session(subject_id)

        assert await service.validate_session(first) is None
        assert await service.validate_session(second) is not None

    async def test_lifetime_and_inactivity_timeout_reach_the_sessions(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """A 30-day session with a 1-day timeout first expires after a day."""
        service = SessionServiceFactory(
            session_factory,
            secret_key="test-secret",
            lifetime=timedelta(days=30),
            inactivity_timeout=timedelta(days=1),
        )
        token = await service.create_session(subject_id)
        first = await service.validate_session(token, update_activity=False)
        assert first is not None
        assert abs(first.expires_at - first.created_at - timedelta(days=1)) < SLACK

        # Signed in 29.5 days ago, last used 23 hours ago.
        now = datetime.now(UTC)
        async with session_factory() as db:
            await db.execute(
                update(Session)
                .where(Session.subject_id == subject_id)
                .values(
                    created_at=now - timedelta(days=29, hours=12),
                    expires_at=now + timedelta(hours=1),
                )
            )
            await db.commit()

        session = await service.validate_session(token)

        # Extended by a day, but no further than 30 days after sign-in.
        assert session is not None
        lifetime = session.expires_at - session.created_at
        assert abs(lifetime - timedelta(days=30)) < SLACK


# =============================================================================
# RoleServiceFactory Tests
# =============================================================================


@pytest.mark.anyio
class TestRoleServiceFactory:
    """Tests for RoleServiceFactory."""

    async def test_assign_role(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """assign_role should create a role assignment."""
        service = RoleServiceFactory(session_factory)

        assignment = await service.assign_role(subject_id, "admin")

        assert assignment is not None
        assert assignment.subject_id == subject_id

    @pytest.mark.parametrize(
        "assignment",
        [
            {"expires_at": datetime.now(UTC) - timedelta(days=1)},
            {"scope_type": ScopeType.TEAM, "scope_id": "team-1"},
        ],
    )
    @USES_WHAT_GOES
    async def test_has_role_counts_only_global_live_assignments(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
        assignment: dict[str, Any],
    ) -> None:
        async with session_factory() as session:
            await role_service(session).assign_role(subject_id, "admin", **assignment)
            await session.commit()

        assert not await RoleServiceFactory(session_factory).has_role(
            subject_id, "admin"
        )

    async def test_assign_role_with_granted_by(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """assign_role should record who granted the role."""
        async with session_factory() as session:
            session.add(Subject(id="admin_user", email="admin@test.com"))
            await session.commit()
        service = RoleServiceFactory(session_factory)

        assignment = await service.assign_role(
            subject_id, "user", granted_by="admin_user"
        )

        assert assignment.granted_by == "admin_user"

    async def test_get_roles_carries_permissions(
        self, session_factory: async_sessionmaker, subject_id: str
    ) -> None:
        async with session_factory() as session:
            roles = role_service(session)
            await roles.create_role("editor", ["article:edit"])
            await roles.assign_role(subject_id, "editor")
            await session.commit()

        [editor] = await RoleServiceFactory(session_factory).get_roles(subject_id)

        assert editor.name == "editor"
        assert editor.has_permission("article:edit")

    async def test_get_subject_roles_returns_assigned_roles(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """get_subject_roles should return all assigned role names."""
        service = RoleServiceFactory(session_factory)
        await service.assign_role(subject_id, "admin")
        await service.assign_role(subject_id, "user")

        roles = await service.get_subject_roles(subject_id)

        assert "admin" in roles
        assert "user" in roles
        assert len(roles) == 2

    async def test_get_subject_roles_returns_empty_list_when_no_roles(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """get_subject_roles should return empty list for subject without roles."""
        service = RoleServiceFactory(session_factory)

        roles = await service.get_subject_roles(subject_id)

        assert roles == []

    async def test_has_role_returns_true_when_assigned(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """has_role should return True when subject has the role."""
        service = RoleServiceFactory(session_factory)
        await service.assign_role(subject_id, "admin")

        result = await service.has_role(subject_id, "admin")

        assert result is True

    async def test_has_role_returns_false_when_not_assigned(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """has_role should return False when subject doesn't have the role."""
        service = RoleServiceFactory(session_factory)

        result = await service.has_role(subject_id, "admin")

        assert result is False

    async def test_revoke_role(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """revoke_role should remove the role assignment."""
        service = RoleServiceFactory(session_factory)
        await service.assign_role(subject_id, "admin")

        # Verify role is assigned
        assert await service.has_role(subject_id, "admin")

        # Revoke
        await service.revoke_role(subject_id, "admin")

        # Role should no longer be assigned
        assert not await service.has_role(subject_id, "admin")

    async def test_revoke_role_ignores_nonexistent_assignment(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """revoke_role should not raise when assignment doesn't exist."""
        service = RoleServiceFactory(session_factory)

        # Should not raise
        await service.revoke_role(subject_id, "admin")


# =============================================================================
# create_subject_loader Tests
# =============================================================================


@pytest.mark.anyio
class TestCreateSubjectLoader:
    """Tests for create_subject_loader function."""

    async def test_loader_returns_subject_for_valid_id(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """Subject loader should return subject for valid ID."""
        loader = create_subject_loader(session_factory)

        subject = await loader(subject_id)

        assert subject is not None
        assert subject.id == subject_id

    async def test_loader_returns_none_for_invalid_id(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,  # noqa: ARG002
    ) -> None:
        """Subject loader should return None for invalid ID."""
        loader = create_subject_loader(session_factory)

        subject = await loader("nonexistent-id")

        assert subject is None

    async def test_loader_is_reusable(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
    ) -> None:
        """Subject loader can be called multiple times."""
        loader = create_subject_loader(session_factory)

        subject1 = await loader(subject_id)
        subject2 = await loader(subject_id)

        assert subject1 is not None
        assert subject2 is not None
        assert subject1.id == subject2.id


# =============================================================================
# get_subject_roles Function Tests
# =============================================================================


@pytest.mark.anyio
class TestGetSubjectRolesFunction:
    """Tests for get_subject_roles convenience function."""

    async def test_returns_roles_for_subject(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """get_subject_roles should return role names for subject."""
        # Assign roles using factory
        role_factory = RoleServiceFactory(session_factory)
        await role_factory.assign_role(subject_id, "admin")
        await role_factory.assign_role(subject_id, "moderator")

        # Use convenience function
        roles = await get_subject_roles(session_factory, subject_id)

        assert "admin" in roles
        assert "moderator" in roles
        assert len(roles) == 2

    async def test_returns_empty_list_for_subject_without_roles(
        self,
        session_factory: async_sessionmaker,
        subject_id: str,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """get_subject_roles should return empty list when no roles assigned."""
        roles = await get_subject_roles(session_factory, subject_id)

        assert roles == []


# =============================================================================
# Integration Tests
# =============================================================================


@pytest.mark.anyio
class TestFactoriesIntegration:
    """Integration tests combining multiple factories."""

    async def test_full_auth_workflow(
        self,
        session_factory: async_sessionmaker,
        roles_created: list[str],  # noqa: ARG002
    ) -> None:
        """Test a complete authentication and authorization workflow."""
        # Create a subject
        subject_id = f"user_{secrets.token_hex(8)}"
        async with session_factory() as session:
            repo = SubjectRepository(session=session)
            await repo.create(
                id=subject_id,
                email=f"{subject_id}@test.com",
                hashed_password="hashed",
                is_active=True,
                is_verified=True,
            )
            await session.commit()

        # Create session
        session_service = SessionServiceFactory(session_factory, "secret")
        token = await session_service.create_session(
            subject_id,
            ip_address="10.0.0.1",
            user_agent="Integration Test",
        )

        # Validate session
        auth_session = await session_service.validate_session(token)
        assert auth_session is not None
        assert auth_session.subject_id == subject_id

        # Load subject
        loader = create_subject_loader(session_factory)
        subject = await loader(auth_session.subject_id)
        assert subject is not None
        assert subject.email == f"{subject_id}@test.com"

        # Assign roles
        role_service = RoleServiceFactory(session_factory)
        await role_service.assign_role(subject_id, "user")
        await role_service.assign_role(subject_id, "admin")

        # Check roles
        roles = await get_subject_roles(session_factory, subject_id)
        assert "user" in roles
        assert "admin" in roles

        # Check specific role
        assert await role_service.has_role(subject_id, "admin")
        assert not await role_service.has_role(subject_id, "moderator")

        # Revoke admin
        await role_service.revoke_role(subject_id, "admin")
        assert not await role_service.has_role(subject_id, "admin")
        assert await role_service.has_role(subject_id, "user")

        # Logout
        await session_service.revoke_session_by_token(token)
        assert await session_service.validate_session(token) is None


@pytest.mark.anyio
async def test_revoke_all_sessions_with_several_on_sqlite(
    session_factory, subject_id: str
) -> None:
    """get_one_by would raise here: several rows match."""
    async with session_factory() as session:
        service = SessionService(
            storage=SessionRepository(session=session), hash_key="k"
        )
        for _ in range(3):
            await service.create_session(subject_id)

        assert await service.revoke_all_sessions(subject_id) == 3
        assert await service.list_sessions(subject_id) == []


@pytest.mark.anyio
async def test_email_verification_with_several_tokens_on_sqlite(
    session_factory, subject_id: str
) -> None:
    """A third send, then verifying, used to hit several matching rows."""
    async with session_factory() as session:
        service = EmailVerificationService(
            storage=EmailVerificationTokenRepository(session=session),
            hash_key="k",
            cooldown=timedelta(0),
        )
        for _ in range(3):
            token = await service.create_token("a@example.com", subject_id)

        await service.verify_token(token)
        await service.invalidate_tokens_for_email("a@example.com")

        cooling = EmailVerificationService(
            storage=service.storage, hash_key="k", cooldown=timedelta(seconds=60)
        )
        with pytest.raises(VerificationCooldownError):
            await cooling.create_token("a@example.com", subject_id)


@pytest.mark.anyio
async def test_sql_lockout_outlasts_the_counting_window(session_factory) -> None:
    """The lock is kept: it ends after lockout_duration, not with the window."""
    limiter = RateLimiter(
        RateLimitConfig(
            max_attempts=2,
            window=timedelta(minutes=1),
            lockout_duration=timedelta(hours=1),
        ),
        SQLAlchemyRateLimitStore(session_factory),
    )
    for _ in range(3):
        await limiter.check("k", increment=True)

    # The attempts fall out of the window...
    async with session_factory() as session:
        await session.execute(
            update(LoginAttempt).values(
                timestamp=datetime.now(UTC) - timedelta(hours=1)
            )
        )
        await session.commit()

    # ...but the key stays locked.
    assert not (await limiter.check("k", increment=True)).allowed


@pytest.mark.anyio
async def test_sql_attempts_on_keys_nobody_revisits_go(session_factory) -> None:
    """Keys can be attacker-chosen (sprayed names, rotating addresses)."""
    store = SQLAlchemyRateLimitStore(session_factory)
    await store.increment("sprayed")
    async with session_factory() as session:
        await session.execute(
            update(LoginAttempt).values(timestamp=datetime.now(UTC) - timedelta(days=2))
        )
        await session.commit()

    await store.increment("someone-else")

    assert await store.get("sprayed") is None


@pytest.mark.anyio
async def test_sql_lock_holds_once_its_attempts_are_gone(session_factory) -> None:
    limiter = RateLimiter(
        RateLimitConfig(
            max_attempts=2,
            window=timedelta(minutes=1),
            lockout_duration=timedelta(days=3),
        ),
        SQLAlchemyRateLimitStore(session_factory),
    )
    for _ in range(3):
        await limiter.check("k", increment=True)
    async with session_factory() as session:
        await session.execute(delete(LoginAttempt))
        await session.commit()

    assert not (await limiter.check("k")).allowed


@pytest.mark.anyio
async def test_sql_concurrent_locks_on_one_key_both_succeed(session_factory) -> None:
    """Both used to insert the lock row, and the second failed."""
    store = SQLAlchemyRateLimitStore(session_factory)
    until = datetime.now(UTC) + timedelta(minutes=15)

    async with anyio.create_task_group() as tasks:
        for minutes in (0, 1, 2, 3):
            tasks.start_soon(
                store.set,
                "k",
                RateLimitEntry(locked_until=until + timedelta(minutes=minutes)),
            )

    async with session_factory() as session:
        locks = (await session.execute(select(RateLimitLock))).scalars().all()
    assert len(locks) == 1
