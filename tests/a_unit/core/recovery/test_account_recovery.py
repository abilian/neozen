"""Tests for the account recovery service."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import anyio.lowlevel
import pytest

from neozen.core.factors.password_policy import (
    PasswordPolicy,
    PasswordPolicyValidator,
    PasswordPolicyViolation,
)
from neozen.core.organizations import Actor
from neozen.core.recovery import (
    AccountRecoveryConfig,
    AccountRecoveryService,
    RecoveryMethod,
    RecoveryOption,
)
from tests.a_unit.core.factors.test_password_policy import (
    MockHasher,
    MockPasswordHistory,
)
from tests.conftest import MockStorage


@dataclass
class FakeSubject:
    """Fake subject for testing."""

    id: str
    email: str
    totp_enabled: bool = False
    active: bool = True


@dataclass
class FakeRecoveryKey:
    """Fake recovery key for testing."""

    id: str
    subject_id: str
    key_hash: str
    created_at: datetime
    used_at: datetime | None = None


@dataclass
class FakeRecoverySession:
    """Fake recovery session for testing."""

    id: str
    subject_id: str
    method: str
    created_at: datetime
    expires_at: datetime
    verified_at: datetime | None = None
    code_tried_at: datetime | None = None
    completed_at: datetime | None = None
    ip_address: str | None = None


class FakeSubjectLookup:
    """Fake subject lookup for testing."""

    def __init__(self) -> None:
        self.subjects: dict[str, FakeSubject] = {}

    def add(self, subject: FakeSubject) -> None:
        self.subjects[subject.email] = subject

    async def get_by_email(self, email: str) -> FakeSubject | None:
        return self.subjects.get(email)

    async def get_by_id(self, subject_id: str) -> FakeSubject | None:
        for subject in self.subjects.values():
            if subject.id == subject_id and subject.active:
                return subject
        return None


class FakeRecoveryKeyRepository:
    """Fake recovery key repository for testing."""

    def __init__(self) -> None:
        self.keys: dict[str, FakeRecoveryKey] = {}
        self._counter = 0

    async def create(self, **kwargs: Any) -> FakeRecoveryKey:
        self._counter += 1
        key = FakeRecoveryKey(id=f"key-{self._counter}", **kwargs)
        self.keys[key.id] = key
        return key

    async def get_by_hash(self, key_hash: str) -> FakeRecoveryKey | None:
        for key in self.keys.values():
            if key.key_hash == key_hash:
                return key
        return None

    async def mark_used(self, key_id: str, used_at: datetime) -> bool:
        if key_id in self.keys and self.keys[key_id].used_at is None:
            key = self.keys[key_id]
            self.keys[key_id] = FakeRecoveryKey(
                id=key.id,
                subject_id=key.subject_id,
                key_hash=key.key_hash,
                created_at=key.created_at,
                used_at=used_at,
            )
            return True
        return False

    async def get_for_subject(self, subject_id: str) -> FakeRecoveryKey | None:
        for key in self.keys.values():
            if key.subject_id == subject_id and key.used_at is None:
                return key
        return None

    async def delete_for_subject(self, subject_id: str) -> int:
        to_delete = [k for k, v in self.keys.items() if v.subject_id == subject_id]
        for k in to_delete:
            del self.keys[k]
        return len(to_delete)


class FakeRecoverySessionRepository:
    """Fake recovery session repository for testing."""

    def __init__(self) -> None:
        self.sessions: dict[str, FakeRecoverySession] = {}
        self._counter = 0

    async def create(self, **kwargs: Any) -> FakeRecoverySession:
        self._counter += 1
        session_id = f"session-{self._counter}"
        session = FakeRecoverySession(id=session_id, **kwargs)
        self.sessions[session_id] = session
        return session

    async def get_by_id(self, session_id: str) -> FakeRecoverySession | None:
        # A copy, as a database hands out; then a chance for others to run.
        session = self.sessions.get(session_id)
        copy = dataclasses.replace(session) if session else None
        await anyio.lowlevel.checkpoint()
        return copy

    async def claim(self, session_id: str, field: str, at: datetime) -> bool:
        session = self.sessions.get(session_id)
        if session is None or getattr(session, field) is not None:
            return False
        setattr(session, field, at)
        return True

    async def count_started(self, subject_id: str, since: datetime) -> int:
        return sum(
            s.subject_id == subject_id and s.created_at >= since
            for s in self.sessions.values()
        )

    async def update(self, session_id: str, **kwargs: Any) -> None:
        if session_id in self.sessions:
            session = self.sessions[session_id]
            for key, value in kwargs.items():
                setattr(session, key, value)


class FakePasswordChanger:
    """Fake password changer for testing."""

    def __init__(self) -> None:
        self.passwords: dict[str, str] = {}

    async def change_password(self, subject_id: str, new_password: str) -> bool:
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


class FakeBackupCodeChecker:
    """Fake backup code checker for testing."""

    def __init__(self) -> None:
        self.codes: dict[str, set[str]] = {}

    def add_code(self, subject_id: str, code: str) -> None:
        if subject_id not in self.codes:
            self.codes[subject_id] = set()
        self.codes[subject_id].add(code)

    async def verify_backup_code(self, subject_id: str, code: str) -> bool:
        if subject_id not in self.codes:
            return False
        if code in self.codes[subject_id]:
            self.codes[subject_id].remove(code)
            return True
        return False


@pytest.fixture
def subject_lookup() -> FakeSubjectLookup:
    """Create a subject lookup."""
    lookup = FakeSubjectLookup()
    lookup.add(FakeSubject(id="user-1", email="user@example.com"))
    lookup.add(FakeSubject(id="user-2", email="totp@example.com", totp_enabled=True))
    return lookup


@pytest.fixture
def key_repository() -> FakeRecoveryKeyRepository:
    """Create a recovery key repository."""
    return FakeRecoveryKeyRepository()


@pytest.fixture
def session_repository() -> FakeRecoverySessionRepository:
    """Create a recovery session repository."""
    return FakeRecoverySessionRepository()


@pytest.fixture
def password_changer() -> FakePasswordChanger:
    """Create a password changer."""
    return FakePasswordChanger()


@pytest.fixture
def backup_code_checker() -> FakeBackupCodeChecker:
    """Create a backup code checker."""
    checker = FakeBackupCodeChecker()
    checker.add_code("user-2", "12345678")
    return checker


@pytest.fixture
def sessions() -> StubSessions:
    return StubSessions()


@pytest.fixture
def recovery_service(
    sessions: StubSessions,
    subject_lookup: FakeSubjectLookup,
    key_repository: FakeRecoveryKeyRepository,
    session_repository: FakeRecoverySessionRepository,
    password_changer: FakePasswordChanger,
    backup_code_checker: FakeBackupCodeChecker,
) -> AccountRecoveryService:
    """Create an account recovery service."""
    return AccountRecoveryService(
        config=AccountRecoveryConfig(),
        subject_lookup=subject_lookup,
        session_repository=session_repository,
        recovery_key_repository=key_repository,
        password_changer=password_changer,
        token_hash_key="test-secret",
        sessions=sessions,
        api_tokens=sessions,
        oauth_tokens=sessions,
        password_validator=PasswordPolicyValidator(
            PasswordPolicy(require_uppercase=False, require_digit=False)
        ),
        backup_code_checker=backup_code_checker,
    )


class TestAccountRecoveryConfig:
    """Tests for AccountRecoveryConfig."""

    def test_default_config(self) -> None:
        """Test default configuration values."""
        config = AccountRecoveryConfig()
        assert config.session_lifetime == timedelta(hours=1)
        assert config.email_code_length == 6
        assert config.recovery_key_prefix == "nz_rk_"

    def test_custom_config(self) -> None:
        """Test custom configuration."""
        config = AccountRecoveryConfig(
            session_lifetime=timedelta(minutes=30),
            email_code_length=8,
        )
        assert config.session_lifetime == timedelta(minutes=30)
        assert config.email_code_length == 8


class TestRecoveryOption:
    """Tests for RecoveryOption."""

    def test_recovery_option(self) -> None:
        """Test creating a recovery option."""
        option = RecoveryOption(
            method=RecoveryMethod.EMAIL,
            identifier="u***r@example.com",
            available=True,
            hint="Check your email",
        )
        assert option.method == RecoveryMethod.EMAIL
        assert option.identifier == "u***r@example.com"
        assert option.available is True
        assert option.hint == "Check your email"


class TestGetRecoveryOptions:
    """Tests for get_recovery_options."""

    @pytest.mark.anyio
    async def test_get_options_for_existing_user(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test getting recovery options for existing user."""
        options = await recovery_service.get_recovery_options("user@example.com")

        assert len(options) >= 1
        assert any(o.method == RecoveryMethod.EMAIL for o in options)

    @pytest.mark.anyio
    async def test_get_options_for_nonexistent_user(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test getting recovery options for nonexistent user."""
        # Should return fake options to prevent enumeration
        options = await recovery_service.get_recovery_options("nonexistent@example.com")

        assert len(options) >= 1
        # Should return masked email to prevent enumeration
        assert options[0].method == RecoveryMethod.EMAIL
        assert "*" in options[0].identifier

    @pytest.mark.anyio
    async def test_backup_codes_shown_for_totp_user(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test that backup codes option is shown for TOTP users."""
        options = await recovery_service.get_recovery_options("totp@example.com")

        assert any(o.method == RecoveryMethod.BACKUP_CODES for o in options)

    @pytest.mark.anyio
    async def test_recovery_key_shown_when_exists(
        self,
        recovery_service: AccountRecoveryService,
        key_repository: FakeRecoveryKeyRepository,
    ) -> None:
        """Test that recovery key option is shown when key exists."""
        # Create a recovery key for the user
        await key_repository.create(
            subject_id="user-1",
            key_hash="test-hash",
            created_at=datetime.now(UTC),
            used_at=None,
        )

        options = await recovery_service.get_recovery_options("user@example.com")

        assert any(o.method == RecoveryMethod.RECOVERY_KEY for o in options)


class TestInitiateRecovery:
    """Tests for initiate_recovery."""

    @pytest.mark.anyio
    async def test_initiate_email_recovery(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test initiating email recovery."""
        result = await recovery_service.initiate_recovery(
            identifier="user@example.com",
            method=RecoveryMethod.EMAIL,
        )

        assert result.session_id is not None
        assert result.method == RecoveryMethod.EMAIL
        assert result.expires_at > datetime.now(UTC)

    @pytest.mark.anyio
    async def test_initiate_backup_code_recovery(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test initiating backup code recovery."""
        result = await recovery_service.initiate_recovery(
            identifier="totp@example.com",
            method=RecoveryMethod.BACKUP_CODES,
        )

        assert result.session_id is not None
        assert result.method == RecoveryMethod.BACKUP_CODES
        assert result.hint is not None
        assert "backup" in result.hint.lower()

    @pytest.mark.anyio
    async def test_initiate_recovery_for_nonexistent_user(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test initiating recovery for nonexistent user (enumeration prevention)."""
        result = await recovery_service.initiate_recovery(
            identifier="nonexistent@example.com",
            method=RecoveryMethod.EMAIL,
        )

        # Should return a fake session to prevent enumeration
        assert result.session_id is not None
        assert result.expires_at > datetime.now(UTC)


class SlowSessionRepository(FakeRecoverySessionRepository):
    """Its count is a round trip, as a database's is."""

    async def count_started(self, subject_id: str, since: datetime) -> int:
        started = await super().count_started(subject_id, since)
        await anyio.lowlevel.checkpoint()
        return started


@pytest.mark.anyio
async def test_recoveries_started_at_once_keep_the_limit(
    recovery_service: AccountRecoveryService,
) -> None:
    """Each counted before any stored: each got a guess at the short code."""
    repository = SlowSessionRepository()
    recovery_service.session_repository = repository

    async def start() -> None:
        await recovery_service.initiate_recovery(
            "user@example.com", RecoveryMethod.EMAIL
        )

    async with anyio.create_task_group() as tasks:
        for _ in range(20):
            tasks.start_soon(start)

    open_ = [s for s in repository.sessions.values() if s.code_tried_at is None]
    assert len(open_) <= recovery_service.config.max_requests


@pytest.mark.anyio
class TestUnknownAccounts:
    """An unknown address must get the answers an account without MFA gets."""

    async def test_the_options_look_alike(
        self, recovery_service: AccountRecoveryService
    ) -> None:
        known = await recovery_service.get_recovery_options("user@example.com")
        unknown = await recovery_service.get_recovery_options("nobody@example.com")

        assert [o.identifier for o in known] == ["u**r@example.com"]
        assert [o.identifier for o in unknown] == ["n****y@example.com"]
        assert [(o.method, o.available, o.hint) for o in unknown] == [
            (o.method, o.available, o.hint) for o in known
        ]

    @pytest.mark.parametrize(
        "method", [RecoveryMethod.EMAIL, RecoveryMethod.BACKUP_CODES]
    )
    async def test_starting_a_recovery_looks_alike(
        self, recovery_service: AccountRecoveryService, method: RecoveryMethod
    ) -> None:
        known = await recovery_service.initiate_recovery("user@example.com", method)
        unknown = await recovery_service.initiate_recovery("Nobody@Example.com", method)

        expected = {
            RecoveryMethod.EMAIL: "Code sent to {}@example.com",
            RecoveryMethod.BACKUP_CODES: "Enter one of your backup codes",
        }[method]
        assert known.hint == expected.format("u**r")
        assert unknown.hint == expected.format("n****y")


class TestVerifyRecovery:
    """Tests for verify_recovery."""

    @pytest.mark.anyio
    async def test_verify_with_backup_code(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test verifying with backup code."""
        # Initiate recovery
        initiation = await recovery_service.initiate_recovery(
            identifier="totp@example.com",
            method=RecoveryMethod.BACKUP_CODES,
        )

        # Verify with backup code
        verification = await recovery_service.verify_recovery(
            session_id=initiation.session_id,
            code="12345678",
        )

        assert verification.verified is True
        assert verification.session_id == initiation.session_id
        assert verification.error is None

    @pytest.mark.anyio
    async def test_verify_with_invalid_code(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test verifying with invalid code."""
        initiation = await recovery_service.initiate_recovery(
            identifier="totp@example.com",
            method=RecoveryMethod.BACKUP_CODES,
        )

        verification = await recovery_service.verify_recovery(
            session_id=initiation.session_id,
            code="invalid",
        )

        assert verification.verified is False
        assert verification.error is not None

    @pytest.mark.anyio
    async def test_a_wrong_backup_code_ends_the_session(
        self, recovery_service: AccountRecoveryService
    ) -> None:
        """One guess per session, as for the emailed code."""
        initiation = await recovery_service.initiate_recovery(
            identifier="totp@example.com", method=RecoveryMethod.BACKUP_CODES
        )
        await recovery_service.verify_recovery(initiation.session_id, "wrong")

        result = await recovery_service.verify_recovery(
            initiation.session_id, "12345678"
        )

        assert not result.verified

    @pytest.mark.anyio
    async def test_a_subject_starts_a_few_recoveries_a_day(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
    ) -> None:
        """Each session is one guess: their number bounds the guesses."""
        config = recovery_service.config
        for _ in range(config.max_requests + 5):
            await recovery_service.initiate_recovery(
                identifier="totp@example.com", method=RecoveryMethod.BACKUP_CODES
            )

        usable = [s for s in session_repository.sessions.values() if not s.completed_at]
        assert len(usable) == config.max_requests

    @pytest.mark.anyio
    async def test_verify_invalid_session(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test verifying with invalid session."""
        verification = await recovery_service.verify_recovery(
            session_id="invalid-session",
            code="123456",
        )

        assert verification.verified is False
        assert verification.error is not None
        assert (
            "invalid" in verification.error.lower()
            or "expired" in verification.error.lower()
        )

    @pytest.mark.anyio
    async def test_verify_expired_session(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
    ) -> None:
        """Test verifying expired session."""
        # Create an expired session
        expired_session = await session_repository.create(
            subject_id="user-2",
            method=RecoveryMethod.BACKUP_CODES.value,
            created_at=datetime.now(UTC) - timedelta(hours=2),
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )

        verification = await recovery_service.verify_recovery(
            session_id=expired_session.id,
            code="12345678",
        )

        assert verification.verified is False
        assert verification.error is not None
        assert "expired" in verification.error.lower()


class TestCompleteRecovery:
    """Tests for complete_recovery."""

    @pytest.mark.anyio
    async def test_complete_recovery_success(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
        password_changer: FakePasswordChanger,
        sessions: StubSessions,
    ) -> None:
        """Completing recovery sets the password and signs the subject out."""
        # Create a verified session
        now = datetime.now(UTC)
        session = await session_repository.create(
            subject_id="user-1",
            method=RecoveryMethod.EMAIL.value,
            created_at=now,
            expires_at=now + timedelta(hours=1),
            verified_at=now,
        )

        result = await recovery_service.complete_recovery(
            session_id=session.id,
            new_password="new-secure-password",
        )

        assert result is True
        assert password_changer.passwords.get("user-1") == "new-secure-password"
        assert sessions.revoked_for == ["user-1"]
        assert sessions.tokens_revoked_for == ["user-1"]
        assert sessions.oauth_revoked_for == ["user-1"]

    @pytest.mark.anyio
    async def test_a_refused_password_leaves_the_session_open(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
        password_changer: FakePasswordChanger,
    ) -> None:
        now = datetime.now(UTC)
        session = await session_repository.create(
            subject_id="user-1",
            method=RecoveryMethod.EMAIL.value,
            created_at=now,
            expires_at=now + timedelta(hours=1),
            verified_at=now,
        )

        with pytest.raises(PasswordPolicyViolation):
            await recovery_service.complete_recovery(session.id, "short")

        assert "user-1" not in password_changer.passwords
        assert await recovery_service.complete_recovery(session.id, "long_enough")

    @pytest.mark.anyio
    async def test_without_a_validator_the_default_policy_applies(
        self,
        sessions: StubSessions,
        subject_lookup: FakeSubjectLookup,
        key_repository: FakeRecoveryKeyRepository,
        session_repository: FakeRecoverySessionRepository,
        password_changer: FakePasswordChanger,
    ) -> None:
        service = AccountRecoveryService(
            config=AccountRecoveryConfig(),
            subject_lookup=subject_lookup,
            session_repository=session_repository,
            recovery_key_repository=key_repository,
            password_changer=password_changer,
            token_hash_key="test-secret",
            sessions=sessions,
            api_tokens=None,
            oauth_tokens=None,
        )
        now = datetime.now(UTC)
        session = await session_repository.create(
            subject_id="user-1",
            method=RecoveryMethod.EMAIL.value,
            created_at=now,
            expires_at=now + timedelta(hours=1),
            verified_at=now,
        )

        with pytest.raises(PasswordPolicyViolation):
            await service.complete_recovery(session.id, "long_enough")  # no digit

        assert await service.complete_recovery(session.id, "Long-enough-1")

    @pytest.mark.anyio
    async def test_a_session_completes_once(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
    ) -> None:
        """A second completion, racing the first, changes nothing."""
        session = await _verified_session(session_repository)
        changer = ReentrantChanger(recovery_service, session.id)
        recovery_service.password_changer = changer

        assert await recovery_service.complete_recovery(session.id, "first-password")

        assert changer.changed == ["first-password"]
        assert changer.nested_result is False

    @pytest.mark.anyio
    async def test_a_disabled_subject_cannot_complete(
        self,
        recovery_service: AccountRecoveryService,
        subject_lookup: FakeSubjectLookup,
        password_changer: FakePasswordChanger,
    ) -> None:
        """Disabled after the recovery key was checked: no new password."""
        key = await recovery_service.generate_recovery_key("user-1")
        initiation = await recovery_service.initiate_recovery(
            identifier="user@example.com", method=RecoveryMethod.RECOVERY_KEY
        )
        assert (
            await recovery_service.verify_recovery(initiation.session_id, key)
        ).verified
        subject_lookup.subjects["user@example.com"].active = False

        result = await recovery_service.complete_recovery(
            initiation.session_id, "new-password"
        )

        assert result is False
        assert "user-1" not in password_changer.passwords

    @pytest.mark.anyio
    async def test_a_reused_password_is_refused(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
    ) -> None:
        recovery_service.password_validator = PasswordPolicyValidator(
            PasswordPolicy(
                require_uppercase=False, require_digit=False, password_history_count=3
            ),
            hasher=MockHasher(),
            history_repository=MockStorage(MockPasswordHistory, []),
        )
        first = await _verified_session(session_repository)
        assert await recovery_service.complete_recovery(first.id, "same-password")

        second = await _verified_session(session_repository)
        with pytest.raises(PasswordPolicyViolation, match="used recently"):
            await recovery_service.complete_recovery(second.id, "same-password")

    @pytest.mark.anyio
    async def test_complete_recovery_unverified(
        self,
        recovery_service: AccountRecoveryService,
        session_repository: FakeRecoverySessionRepository,
        sessions: StubSessions,
    ) -> None:
        """Test completing recovery without verification."""
        # Create an unverified session
        now = datetime.now(UTC)
        session = await session_repository.create(
            subject_id="user-1",
            method=RecoveryMethod.EMAIL.value,
            created_at=now,
            expires_at=now + timedelta(hours=1),
            verified_at=None,  # Not verified
        )

        result = await recovery_service.complete_recovery(
            session_id=session.id,
            new_password="new-password",
        )

        assert result is False
        assert sessions.revoked_for == []
        assert sessions.tokens_revoked_for == []
        assert sessions.oauth_revoked_for == []

    @pytest.mark.anyio
    async def test_complete_recovery_invalid_session(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test completing recovery with invalid session."""
        result = await recovery_service.complete_recovery(
            session_id="invalid-session",
            new_password="new-password",
        )

        assert result is False


async def _verified_session(
    repository: FakeRecoverySessionRepository,
) -> FakeRecoverySession:
    now = datetime.now(UTC)
    return await repository.create(
        subject_id="user-1",
        method=RecoveryMethod.EMAIL.value,
        created_at=now,
        expires_at=now + timedelta(hours=1),
        verified_at=now,
    )


class ReentrantChanger:
    """Completes the same session again while changing the password."""

    def __init__(self, service: AccountRecoveryService, session_id: str) -> None:
        self.service = service
        self.session_id = session_id
        self.changed: list[str] = []
        self.nested_result: bool | None = None

    async def change_password(self, subject_id: str, new_password: str) -> bool:
        self.changed.append(new_password)
        if self.nested_result is None:
            self.nested_result = False  # not re-entered past this point
            self.nested_result = await self.service.complete_recovery(
                self.session_id, "second-password"
            )
        return True


class TestGenerateRecoveryKey:
    """Tests for generate_recovery_key."""

    @pytest.mark.anyio
    async def test_generate_recovery_key(
        self,
        recovery_service: AccountRecoveryService,
        key_repository: FakeRecoveryKeyRepository,
    ) -> None:
        """Test generating a recovery key."""
        key = await recovery_service.generate_recovery_key("user-1")

        assert key is not None
        assert key.startswith("nz_rk_")
        assert len(key_repository.keys) == 1

    @pytest.mark.anyio
    async def test_generate_recovery_key_replaces_existing(
        self,
        recovery_service: AccountRecoveryService,
        key_repository: FakeRecoveryKeyRepository,
    ) -> None:
        """Test that generating a new key invalidates the old one."""
        # Generate first key
        key1 = await recovery_service.generate_recovery_key("user-1")

        # Generate second key
        key2 = await recovery_service.generate_recovery_key("user-1")

        assert key1 != key2
        # Old key should be deleted
        assert len(key_repository.keys) == 1


class TestEmailMasking:
    """Tests for email masking."""

    @pytest.mark.anyio
    async def test_email_masking(
        self,
        recovery_service: AccountRecoveryService,
    ) -> None:
        """Test that email addresses are properly masked."""
        options = await recovery_service.get_recovery_options("user@example.com")

        email_option = next(
            (o for o in options if o.method == RecoveryMethod.EMAIL), None
        )
        assert email_option is not None
        # Should be masked like "u***r@example.com"
        assert "@example.com" in email_option.identifier
        assert "***" in email_option.identifier or "*" in email_option.identifier


class CapturingRecoverySender:
    """Keeps the codes it is asked to send."""

    def __init__(self) -> None:
        self.codes: list[str] = []

    async def send_recovery_email(
        self, email: str, session_id: str, code: str, expires_at: Any
    ) -> bool:
        self.codes.append(code)
        return True


@pytest.mark.anyio
class TestEmailRecoveryCode:
    """The code sent by email is what proves control of the mailbox."""

    @pytest.fixture
    def sender(self) -> CapturingRecoverySender:
        return CapturingRecoverySender()

    @pytest.fixture
    def service(
        self,
        recovery_service: AccountRecoveryService,
        sender: CapturingRecoverySender,
    ) -> AccountRecoveryService:
        recovery_service.email_sender = sender
        return recovery_service

    async def _initiate(self, service: AccountRecoveryService) -> str:
        initiation = await service.initiate_recovery(
            identifier="user@example.com", method=RecoveryMethod.EMAIL
        )
        return initiation.session_id

    async def test_the_emailed_code_verifies(
        self, service: AccountRecoveryService, sender: CapturingRecoverySender
    ) -> None:
        session_id = await self._initiate(service)

        result = await service.verify_recovery(session_id, sender.codes[-1])

        assert result.verified

    async def test_a_disabled_account_gets_no_code(
        self,
        service: AccountRecoveryService,
        sender: CapturingRecoverySender,
        subject_lookup: FakeSubjectLookup,
    ) -> None:
        """It answered as for an active one, and emailed the code."""
        subject_lookup.subjects["user@example.com"].active = False

        await self._initiate(service)

        assert sender.codes == []

    async def test_a_wrong_code_is_refused(
        self, service: AccountRecoveryService, sender: CapturingRecoverySender
    ) -> None:
        session_id = await self._initiate(service)
        wrong = "000000" if sender.codes[-1] != "000000" else "111111"

        result = await service.verify_recovery(session_id, wrong)

        assert not result.verified
        assert not await service.complete_recovery(session_id, "new-password-1")

    async def test_concurrent_guesses_get_one_try(
        self, service: AccountRecoveryService, sender: CapturingRecoverySender
    ) -> None:
        """Guesses sent at once share the one try a code allows."""
        session_id = await self._initiate(service)
        right = sender.codes[-1]
        wrong = "000000" if right != "000000" else "111111"
        results = {}

        async def guess(code: str) -> None:
            results[code] = await service.verify_recovery(session_id, code)

        async with anyio.create_task_group() as tg:
            tg.start_soon(guess, wrong)
            tg.start_soon(guess, right)

        assert not results[right].verified
        assert not await service.complete_recovery(session_id, "new-password-1")

    async def test_a_wrong_code_ends_the_session(
        self, service: AccountRecoveryService, sender: CapturingRecoverySender
    ) -> None:
        """No second guess: a 6-digit code can't be brute-forced."""
        session_id = await self._initiate(service)
        wrong = "000000" if sender.codes[-1] != "000000" else "111111"
        await service.verify_recovery(session_id, wrong)

        result = await service.verify_recovery(session_id, sender.codes[-1])

        assert not result.verified
