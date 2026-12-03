"""Unit tests for password reset service."""

from __future__ import annotations

import dataclasses
import inspect
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import anyio.lowlevel
import pytest

from neozen.core.factors.password_policy import (
    PasswordPolicy,
    PasswordPolicyValidator,
)
from neozen.core.organizations import Actor
from neozen.core.recovery.account_recovery import AccountRecoveryService
from neozen.core.recovery.password_reset import (
    PasswordResetConfig,
    PasswordResetService,
)
from tests.a_unit.core.factors.test_password_policy import (
    MockHasher,
    MockPasswordHistory,
)
from tests.conftest import MockStorage


@dataclass
class MockSubject:
    """Mock subject for testing."""

    id: str
    email: str
    is_active: bool = True


@dataclass
class MockPasswordResetToken:
    """Mock password reset token for testing."""

    id: str
    subject_id: str
    token_hash: str
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None = None
    ip_address: str | None = None


class MockTokenRepository:
    """Mock token repository for testing."""

    def __init__(self) -> None:
        self._tokens: dict[str, MockPasswordResetToken] = {}
        self._by_hash: dict[str, str] = {}
        self._counter = 0

    async def create(self, **kwargs: Any) -> MockPasswordResetToken:
        """Create a new token."""
        self._counter += 1
        token_id = f"token_{self._counter}"
        token = MockPasswordResetToken(
            id=token_id,
            subject_id=kwargs["subject_id"],
            token_hash=kwargs["token_hash"],
            created_at=kwargs["created_at"],
            expires_at=kwargs["expires_at"],
            used_at=kwargs.get("used_at"),
            ip_address=kwargs.get("ip_address"),
        )
        self._tokens[token_id] = token
        self._by_hash[kwargs["token_hash"]] = token_id
        return token

    async def get_by_hash(self, token_hash: str) -> MockPasswordResetToken | None:
        """Get token by hash."""
        token_id = self._by_hash.get(token_hash)
        if token_id:
            return self._tokens.get(token_id)
        return None

    async def mark_used(self, token_id: str, used_at: datetime) -> bool:
        """Mark token as used."""
        if token_id in self._tokens and self._tokens[token_id].used_at is None:
            token = self._tokens[token_id]
            self._tokens[token_id] = MockPasswordResetToken(
                id=token.id,
                subject_id=token.subject_id,
                token_hash=token.token_hash,
                created_at=token.created_at,
                expires_at=token.expires_at,
                used_at=used_at,
                ip_address=token.ip_address,
            )
            return True
        return False

    async def count_pending(self, subject_id: str, since: datetime) -> int:
        """Count pending tokens."""
        count = 0
        for token in self._tokens.values():
            if (
                token.subject_id == subject_id
                and token.created_at >= since
                and token.used_at is None
            ):
                count += 1
        return count

    async def invalidate_all(self, subject_id: str) -> int:
        """Invalidate all pending tokens for subject."""
        now = datetime.now(UTC)
        count = 0
        for token_id, token in list(self._tokens.items()):
            if token.subject_id == subject_id and token.used_at is None:
                self._tokens[token_id] = MockPasswordResetToken(
                    id=token.id,
                    subject_id=token.subject_id,
                    token_hash=token.token_hash,
                    created_at=token.created_at,
                    expires_at=token.expires_at,
                    used_at=now,
                    ip_address=token.ip_address,
                )
                count += 1
        return count


class MockSubjectLookup:
    """Mock subject lookup for testing."""

    def __init__(self, subjects: dict[str, MockSubject] | None = None) -> None:
        self._subjects = subjects or {}

    async def get_by_email(self, email: str) -> MockSubject | None:
        """Get subject by email."""
        return self._subjects.get(email)

    async def get_by_id(self, subject_id: str) -> MockSubject | None:
        return next((s for s in self._subjects.values() if s.id == subject_id), None)

    def add_subject(self, subject: MockSubject) -> None:
        """Add a subject."""
        self._subjects[subject.email] = subject


class MockPasswordChanger:
    """Mock password changer for testing."""

    def __init__(self) -> None:
        self.passwords: dict[str, str] = {}
        self.fail_for: set[str] = set()

    async def change_password(self, subject_id: str, new_password: str) -> bool:
        """Change password."""
        if subject_id in self.fail_for:
            return False
        self.passwords[subject_id] = new_password
        return True


@dataclass
class StubSessions:
    """Records whose sessions, API tokens and OAuth tokens were revoked."""

    revoked_for: list[str] = field(default_factory=list)
    tokens_revoked_for: list[str] = field(default_factory=list)
    oauth_revoked_for: list[str] = field(default_factory=list)

    async def revoke_all_sessions(self, subject_id: str) -> int:
        self.revoked_for.append(subject_id)
        return 1

    async def revoke_all(self, subject_id: str, *, actor_id: Actor) -> int:
        self.tokens_revoked_for.append(subject_id)
        return 1

    async def revoke_all_oauth_tokens(self, subject_id: str) -> int:
        self.oauth_revoked_for.append(subject_id)
        return 1


@dataclass
class MockEmailSender:
    """Mock email sender for testing."""

    sent_emails: list[dict[str, Any]] = field(default_factory=list)

    async def send_reset_email(
        self,
        email: str,
        token: str,
        expires_at: datetime,
    ) -> bool:
        """Send reset email."""
        self.sent_emails.append({
            "email": email,
            "token": token,
            "expires_at": expires_at,
        })
        return True


LENGTH_ONLY = PasswordPolicy(require_uppercase=False, require_digit=False)


@pytest.fixture
def config() -> PasswordResetConfig:
    """Create password reset config."""
    return PasswordResetConfig(
        token_lifetime=timedelta(hours=1),
        max_pending_requests=3,
        rate_limit_window=timedelta(hours=24),
    )


@pytest.fixture
def token_repo() -> MockTokenRepository:
    """Create mock token repository."""
    return MockTokenRepository()


@pytest.fixture
def subject_lookup() -> MockSubjectLookup:
    """Create mock subject lookup."""
    lookup = MockSubjectLookup()
    lookup.add_subject(MockSubject(id="user1", email="user@example.com"))
    return lookup


@pytest.fixture
def password_changer() -> MockPasswordChanger:
    """Create mock password changer."""
    return MockPasswordChanger()


@pytest.fixture
def sessions() -> StubSessions:
    return StubSessions()


@pytest.fixture
def email_sender() -> MockEmailSender:
    """Create mock email sender."""
    return MockEmailSender()


@pytest.fixture
def service(
    config: PasswordResetConfig,
    token_repo: MockTokenRepository,
    subject_lookup: MockSubjectLookup,
    password_changer: MockPasswordChanger,
    sessions: StubSessions,
    email_sender: MockEmailSender,
) -> PasswordResetService:
    """Create password reset service."""
    return PasswordResetService(
        config=config,
        token_repository=token_repo,
        subject_lookup=subject_lookup,
        password_changer=password_changer,
        token_hash_key="test_secret_key",
        sessions=sessions,
        api_tokens=sessions,
        oauth_tokens=sessions,
        password_validator=PasswordPolicyValidator(LENGTH_ONLY),
        email_sender=email_sender,
    )


class SlowTokenRepository(MockTokenRepository):
    """Its count is a round trip, as a database's is."""

    async def count_pending(self, subject_id: str, since: datetime) -> int:
        pending = await super().count_pending(subject_id, since)
        await anyio.lowlevel.checkpoint()
        return pending


@pytest.mark.anyio
async def test_requests_at_once_keep_the_pending_limit(
    service: PasswordResetService, email_sender: MockEmailSender
) -> None:
    """Each counted before any stored: each sent a link."""
    service.token_repository = SlowTokenRepository()

    async with anyio.create_task_group() as tasks:
        for _ in range(10):
            tasks.start_soon(service.request_reset, "user@example.com")

    assert len(email_sender.sent_emails) <= service.config.max_pending_requests


class TestPasswordResetConfig:
    """Tests for PasswordResetConfig."""

    def test_default_values(self) -> None:
        """Test default configuration values."""
        config = PasswordResetConfig()

        assert config.token_lifetime == timedelta(hours=1)
        assert config.max_pending_requests == 3
        assert config.rate_limit_window == timedelta(hours=24)
        assert config.token_prefix == "nz_pr_"


class TestPasswordResetService:
    """Tests for PasswordResetService."""

    @pytest.mark.anyio
    async def test_request_reset_existing_user(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test requesting reset for existing user."""
        result = await service.request_reset("user@example.com")

        assert result.success is True
        assert result.token_sent is True
        assert len(email_sender.sent_emails) == 1

    @pytest.mark.anyio
    async def test_the_link_goes_to_the_stored_address(
        self,
        service: PasswordResetService,
        subject_lookup: MockSubjectLookup,
        email_sender: MockEmailSender,
    ) -> None:
        """Not to what was typed: a loose lookup could match a look-alike."""
        subject_lookup._subjects["USER@example.com"] = subject_lookup._subjects[
            "user@example.com"
        ]

        await service.request_reset("USER@example.com")

        assert [e["email"] for e in email_sender.sent_emails] == ["user@example.com"]

    @pytest.mark.anyio
    async def test_request_reset_nonexistent_user(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test requesting reset for nonexistent user."""
        result = await service.request_reset("nonexistent@example.com")

        # Should still return success to prevent enumeration
        assert result.success is True
        assert result.token_sent is True
        # But no email should be sent
        assert len(email_sender.sent_emails) == 0

    @pytest.mark.anyio
    async def test_a_disabled_account_gets_no_link(
        self,
        service: PasswordResetService,
        subject_lookup: MockSubjectLookup,
        token_repo: MockTokenRepository,
        email_sender: MockEmailSender,
    ) -> None:
        """Answered as for an unknown address, and nothing is sent."""
        subject_lookup.add_subject(
            MockSubject(id="off", email="off@example.com", is_active=False)
        )

        result = await service.request_reset("off@example.com")

        assert result == await service.request_reset("nobody@example.com")
        assert email_sender.sent_emails == []
        assert (
            await token_repo.count_pending("off", datetime.min.replace(tzinfo=UTC)) == 0
        )

    @pytest.mark.anyio
    async def test_request_reset_rate_limit(
        self,
        service: PasswordResetService,
    ) -> None:
        """Test rate limiting of reset requests."""
        # Make max_pending_requests
        for _ in range(3):
            await service.request_reset("user@example.com")

        # Fourth request should still return success (but not send email)
        result = await service.request_reset("user@example.com")
        assert result.success is True

    @pytest.mark.anyio
    async def test_validate_token_valid(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test validating a valid token."""
        await service.request_reset("user@example.com")

        token = email_sender.sent_emails[0]["token"]
        is_valid = await service.validate_token(token)

        assert is_valid is True

    @pytest.mark.anyio
    async def test_validate_token_invalid(
        self,
        service: PasswordResetService,
    ) -> None:
        """Test validating an invalid token."""
        is_valid = await service.validate_token("invalid_token")
        assert is_valid is False

    @pytest.mark.anyio
    async def test_reset_password_success(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
        password_changer: MockPasswordChanger,
    ) -> None:
        """Test successful password reset."""
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        result = await service.reset_password(token, "new_password123")

        assert result.success is True
        assert password_changer.passwords.get("user1") == "new_password123"

    @pytest.mark.anyio
    async def test_a_refused_password_leaves_the_token_usable(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
        password_changer: MockPasswordChanger,
    ) -> None:
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        refused = await service.reset_password(token, "short")

        assert refused.error_code == "weak_password"
        assert "user1" not in password_changer.passwords
        assert (await service.reset_password(token, "long_enough")).success

    @pytest.mark.anyio
    async def test_without_a_validator_the_default_policy_applies(
        self,
        config: PasswordResetConfig,
        token_repo: MockTokenRepository,
        subject_lookup: MockSubjectLookup,
        password_changer: MockPasswordChanger,
        sessions: StubSessions,
        email_sender: MockEmailSender,
    ) -> None:
        service = PasswordResetService(
            config=config,
            token_repository=token_repo,
            subject_lookup=subject_lookup,
            password_changer=password_changer,
            token_hash_key="test_secret_key",
            sessions=sessions,
            api_tokens=None,
            oauth_tokens=None,
            email_sender=email_sender,
        )
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        refused = await service.reset_password(token, "long_enough")  # no digit

        assert refused.error_code == "weak_password"
        assert (await service.reset_password(token, "Long-enough-1")).success

    @pytest.mark.anyio
    async def test_a_reused_password_is_refused(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        service.password_validator = PasswordPolicyValidator(
            dataclasses.replace(LENGTH_ONLY, password_history_count=3),
            hasher=MockHasher(),
            history_repository=MockStorage(MockPasswordHistory, []),
        )
        await service.request_reset("user@example.com")
        assert (
            await service.reset_password(
                email_sender.sent_emails[0]["token"], "password-1"
            )
        ).success

        await service.request_reset("user@example.com")
        again = await service.reset_password(
            email_sender.sent_emails[1]["token"], "password-1"
        )

        assert again.error_code == "weak_password"
        assert "used recently" in again.message

    @pytest.mark.anyio
    async def test_reset_password_signs_the_subject_out(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
        sessions: StubSessions,
    ) -> None:
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        await service.reset_password(token, "new_password123")

        assert sessions.revoked_for == ["user1"]
        assert sessions.tokens_revoked_for == ["user1"]
        assert sessions.oauth_revoked_for == ["user1"]

    @pytest.mark.anyio
    async def test_failed_reset_keeps_sessions(
        self,
        service: PasswordResetService,
        sessions: StubSessions,
    ) -> None:
        await service.reset_password("invalid_token", "new_password")

        assert sessions.revoked_for == []
        assert sessions.tokens_revoked_for == []
        assert sessions.oauth_revoked_for == []

    @pytest.mark.anyio
    async def test_reset_password_invalid_token(
        self,
        service: PasswordResetService,
    ) -> None:
        """Test reset with invalid token."""
        result = await service.reset_password("invalid_token", "new_password")

        assert result.success is False
        assert result.error_code == "invalid_token"

    @pytest.mark.anyio
    async def test_reset_password_used_token(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test reset with already used token."""
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        # First reset should succeed
        result1 = await service.reset_password(token, "new_password1")
        assert result1.success is True

        # Second reset should fail
        result2 = await service.reset_password(token, "new_password2")
        assert result2.success is False
        assert result2.error_code == "token_used"

    @pytest.mark.anyio
    async def test_reset_password_expired_token(
        self,
        token_repo: MockTokenRepository,
        subject_lookup: MockSubjectLookup,
        password_changer: MockPasswordChanger,
    ) -> None:
        """Test reset with expired token."""
        config = PasswordResetConfig(token_lifetime=timedelta(seconds=-1))
        service = PasswordResetService(
            config=config,
            token_repository=token_repo,
            subject_lookup=subject_lookup,
            password_changer=password_changer,
            token_hash_key="test_secret",
            sessions=StubSessions(),
            api_tokens=None,
            oauth_tokens=None,
            password_validator=PasswordPolicyValidator(LENGTH_ONLY),
        )

        # Create an already-expired token
        await service.request_reset("user@example.com")

        # Try to find the token and reset (should fail)
        result = await service.reset_password("any_token", "new_password")
        assert result.success is False

    @pytest.mark.anyio
    async def test_a_link_sent_before_the_account_was_disabled_fails(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
        subject_lookup: MockSubjectLookup,
        password_changer: MockPasswordChanger,
    ) -> None:
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]
        subject_lookup._subjects["user@example.com"].is_active = False

        result = await service.reset_password(token, "new_password")

        assert result.error_code == "invalid_token"
        assert password_changer.passwords == {}

    @pytest.mark.anyio
    async def test_reset_password_change_fails(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
        password_changer: MockPasswordChanger,
    ) -> None:
        """Test reset when password change fails."""
        password_changer.fail_for.add("user1")

        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        result = await service.reset_password(token, "new_password")

        assert result.success is False
        assert result.error_code == "change_failed"

    @pytest.mark.anyio
    async def test_get_token_subject_id(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test getting subject ID from token."""
        await service.request_reset("user@example.com")
        token = email_sender.sent_emails[0]["token"]

        subject_id = await service.get_token_subject_id(token)

        assert subject_id == "user1"

    @pytest.mark.anyio
    async def test_get_token_subject_id_invalid(
        self,
        service: PasswordResetService,
    ) -> None:
        """Test getting subject ID from invalid token."""
        subject_id = await service.get_token_subject_id("invalid_token")
        assert subject_id is None

    @pytest.mark.anyio
    async def test_reset_invalidates_other_tokens(
        self,
        service: PasswordResetService,
        email_sender: MockEmailSender,
    ) -> None:
        """Test that reset invalidates other pending tokens."""
        # Create multiple tokens
        await service.request_reset("user@example.com")
        await service.request_reset("user@example.com")
        token1 = email_sender.sent_emails[0]["token"]
        token2 = email_sender.sent_emails[1]["token"]

        # Reset with first token
        await service.reset_password(token1, "new_password")

        # Second token should now be invalid
        is_valid = await service.validate_token(token2)
        assert is_valid is False

    @pytest.mark.anyio
    async def test_request_with_ip_address(
        self,
        service: PasswordResetService,
        token_repo: MockTokenRepository,
    ) -> None:
        """Test that IP address is recorded."""
        await service.request_reset("user@example.com", ip_address="192.168.1.1")

        # Check token was created with IP
        tokens = list(token_repo._tokens.values())
        assert len(tokens) == 1
        assert tokens[0].ip_address == "192.168.1.1"


@pytest.mark.parametrize("service", [PasswordResetService, AccountRecoveryService])
@pytest.mark.parametrize("tokens", ["api_tokens", "oauth_tokens"])
def test_the_host_says_which_tokens_a_reset_ends(service: type, tokens: str) -> None:
    """A host that issues tokens and left them out kept a way in for whoever
    held the account. `None` is said, not assumed."""
    parameter = inspect.signature(service).parameters[tokens]

    assert parameter.default is inspect.Parameter.empty
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
