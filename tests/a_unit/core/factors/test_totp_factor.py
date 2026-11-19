"""Tests for TOTP authentication factor."""

from __future__ import annotations

import dataclasses
import hashlib
import secrets
import sys
from datetime import UTC, datetime, timedelta

import anyio
import anyio.lowlevel
import pyotp
import pytest
from pwdlib import PasswordHash

from neozen.core.factors.totp import (
    BackupCodeModel,
    InvalidBackupCodeError,
    InvalidTOTPCodeError,
    TOTPAlreadyEnabledError,
    TOTPConfig,
    TOTPError,
    TOTPFactor,
    TOTPLockedError,
    TOTPNotEnabledError,
    TOTPSubjectModel,
    UnusableTOTPSecretError,
)
from neozen.core.security.lockout import LockoutConfig, LockoutManager
from neozen.core.security.rate_limit_store import (
    InMemoryRateLimitStore,
    RateLimitEntry,
)
from tests.conftest import MockStorage


@dataclasses.dataclass
class MockTOTPSubject(TOTPSubjectModel):
    id: str
    email: str
    totp_secret: str | None = None
    totp_enabled: bool = False
    totp_confirmed_at: datetime | None = None
    totp_last_counter: int | None = None


@dataclasses.dataclass
class MockBackupCode(BackupCodeModel):
    id: str
    subject_id: str
    code_hash: str
    used_at: datetime | None
    created_at: datetime


class MockHasher:
    """Simple mock hasher that uses plaintext for testing."""

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        password_str = password if isinstance(password, str) else password.decode()
        hash_str = hash if isinstance(hash, str) else hash.decode()
        return password_str == hash_str, None

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        return password if isinstance(password, str) else password.decode()


class AdvancingStorage(MockStorage[MockTOTPSubject]):
    """A subject store whose `advance` decides on its own copy, as a database."""

    def __init__(self, model: type[MockTOTPSubject], data: list) -> None:
        super().__init__(model, data)
        self.stored: dict[str, int] = {}

    async def advance(self, obj: MockTOTPSubject, field: str, value: int) -> bool:
        current = self.stored.get(obj.id)
        if current is not None and current >= value:
            return False
        self.stored[obj.id] = value
        setattr(obj, field, value)
        return True


@pytest.fixture
def subject_storage() -> MockStorage[MockTOTPSubject]:
    return MockStorage(MockTOTPSubject, [])


@pytest.fixture
def backup_code_storage() -> MockStorage[MockBackupCode]:
    return MockStorage(MockBackupCode, [])


@pytest.fixture
def hasher() -> MockHasher:
    return MockHasher()


@pytest.fixture
def totp_config() -> TOTPConfig:
    return TOTPConfig(issuer="TestApp", backup_code_count=5, backup_code_length=8)


@pytest.fixture
def lockout() -> LockoutManager:
    """A count of its own: the default one is shared by the whole process."""
    return LockoutManager(LockoutConfig(), InMemoryRateLimitStore())


@pytest.fixture
def totp_factor(
    subject_storage: MockStorage[MockTOTPSubject],
    backup_code_storage: MockStorage[MockBackupCode],
    hasher: MockHasher,
    totp_config: TOTPConfig,
    lockout: LockoutManager,
) -> TOTPFactor[MockTOTPSubject]:
    return TOTPFactor(
        config=totp_config,
        subject_repository=subject_storage,
        backup_code_repository=backup_code_storage,
        hasher=hasher,
        lockout=lockout,
    )


@pytest.mark.anyio
class TestBeginEnrollment:
    """Tests for TOTP enrollment initiation."""

    async def test_begin_enrollment_success(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=None,
            totp_enabled=False,
            totp_confirmed_at=None,
        )

        result = await totp_factor.begin_enrollment(subject)

        assert result.secret is not None
        assert len(result.secret) > 0
        assert result.provisioning_uri.startswith("otpauth://totp/")
        assert "TestApp" in result.provisioning_uri
        # Subject should have secret but not be enabled yet
        assert subject.totp_secret is not None
        assert subject.totp_enabled is False

    async def test_begin_enrollment_already_enabled(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        with pytest.raises(TOTPAlreadyEnabledError):
            await totp_factor.begin_enrollment(subject)


@pytest.mark.anyio
class TestConfirmEnrollment:
    """Tests for TOTP enrollment confirmation."""

    async def test_confirm_enrollment_success(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=None,
            totp_enabled=False,
            totp_confirmed_at=None,
        )

        # Begin enrollment
        result = await totp_factor.begin_enrollment(subject)

        # Generate valid code
        totp = pyotp.TOTP(result.secret)
        valid_code = totp.now()

        # Confirm enrollment
        updated_subject, backup_codes = await totp_factor.confirm_enrollment(
            subject, valid_code
        )

        assert updated_subject.totp_enabled is True
        assert updated_subject.totp_confirmed_at is not None
        assert len(backup_codes) == 5  # config.backup_code_count

    async def test_confirm_enrollment_invalid_code(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=None,
            totp_enabled=False,
            totp_confirmed_at=None,
        )

        # Begin enrollment
        await totp_factor.begin_enrollment(subject)

        # Try with invalid code
        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.confirm_enrollment(subject, "000000")

    async def test_confirm_enrollment_already_enabled(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        totp = pyotp.TOTP("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
        valid_code = totp.now()

        with pytest.raises(TOTPAlreadyEnabledError):
            await totp_factor.confirm_enrollment(subject, valid_code)


@pytest.mark.anyio
class TestAuthenticate:
    """Tests for TOTP authentication."""

    async def test_authenticate_success(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        totp = pyotp.TOTP(secret)
        valid_code = totp.now()

        result = await totp_factor.authenticate(subject, valid_code)
        assert result is True

    async def test_a_code_is_good_only_once(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )
        totp = pyotp.TOTP(secret)
        code = totp.now()
        await totp_factor.authenticate(subject, code)

        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.authenticate(subject, code)

        # Nor one from before it, still within the drift allowance.
        earlier = totp.at(datetime.now(UTC) - timedelta(seconds=30))
        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.authenticate(subject, earlier)

        # The next one is fine.
        later = totp.at(datetime.now(UTC) + timedelta(seconds=30))
        assert await totp_factor.authenticate(subject, later) is True

    async def test_one_code_sent_twice_at_once_passes_once(
        self,
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_config: TOTPConfig,
        lockout: LockoutManager,
    ) -> None:
        """With a repository that can advance the counter in the database."""
        storage = AdvancingStorage(MockTOTPSubject, [])
        factor = TOTPFactor(
            config=totp_config,
            subject_repository=storage,
            backup_code_repository=backup_code_storage,
            hasher=hasher,
            lockout=lockout,
        )
        secret = pyotp.random_base32()
        subject = await storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )
        # Both requests loaded the subject before either wrote.
        first, second = dataclasses.replace(subject), dataclasses.replace(subject)
        code = pyotp.TOTP(secret).now()

        assert await factor.authenticate(first, code) is True
        with pytest.raises(InvalidTOTPCodeError):
            await factor.authenticate(second, code)

    async def test_the_code_that_confirmed_enrollment_is_spent(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=False,
        )
        code = pyotp.TOTP(secret).now()
        confirmed, _ = await totp_factor.confirm_enrollment(subject, code)

        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.authenticate(confirmed, code)

    async def test_too_many_wrong_codes_lock_out_even_the_right_one(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )
        for _ in range(5):
            with pytest.raises(InvalidTOTPCodeError):
                await totp_factor.authenticate(subject, "000000x")

        with pytest.raises(TOTPLockedError):
            await totp_factor.authenticate(subject, pyotp.TOTP(secret).now())

    async def test_the_default_count_outlives_the_factor(
        self, subject_storage: MockStorage[MockTOTPSubject]
    ) -> None:
        """Applications build the factor per request: the count must carry over."""
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id=f"user-{secrets.token_hex(8)}",  # the default count is process-wide
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        def per_request() -> TOTPFactor[MockTOTPSubject]:
            return TOTPFactor(config=TOTPConfig(), subject_repository=subject_storage)

        for _ in range(5):
            with pytest.raises(InvalidTOTPCodeError):
                await per_request().authenticate(subject, "000000x")

        with pytest.raises(TOTPLockedError):
            await per_request().authenticate(subject, pyotp.TOTP(secret).now())

    @pytest.mark.parametrize(
        "secret",
        ["JBSWY3DPEHPK3PXP", "not base32!"],
        ids=["80 bits", "not base32"],
    )
    async def test_an_unusable_secret_is_refused_like_a_wrong_code(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
        secret: str,
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        with pytest.raises(UnusableTOTPSecretError) as refused:
            await totp_factor.authenticate(subject, "123456")

        assert isinstance(refused.value, InvalidTOTPCodeError)
        assert "set up TOTP again" in str(refused.value)

    async def test_concurrent_wrong_codes_stop_at_the_limit(
        self, subject_storage: MockStorage[MockTOTPSubject]
    ) -> None:
        """Every guess is counted before its code is checked, so a burst of
        guesses can't all get past a lock none of them has set yet."""

        class SlowStore(InMemoryRateLimitStore):
            """A shared store: every call gives the other requests a turn."""

            async def get(self, key: str) -> RateLimitEntry | None:
                await anyio.lowlevel.checkpoint()
                return await super().get(key)

            async def increment(self, key: str) -> RateLimitEntry:
                await anyio.lowlevel.checkpoint()
                return await super().increment(key)

        lockout = LockoutManager(LockoutConfig(max_failed_attempts=5), SlowStore())
        factor = TOTPFactor(
            config=TOTPConfig(), subject_repository=subject_storage, lockout=lockout
        )
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=pyotp.random_base32(),
            totp_enabled=True,
        )
        checked: list[str] = []

        async def guess() -> None:
            try:
                await factor.authenticate(subject, "000000x")
            except InvalidTOTPCodeError:
                checked.append("wrong")
            except TOTPLockedError:
                pass

        async with anyio.create_task_group() as tg:
            for _ in range(20):
                tg.start_soon(guess)

        assert len(checked) == 5

    async def test_a_right_code_resets_the_count(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1", email="user@example.com", totp_secret=secret, totp_enabled=True
        )
        for _ in range(4):
            with pytest.raises(InvalidTOTPCodeError):
                await totp_factor.authenticate(subject, "000000x")
        assert await totp_factor.authenticate(subject, pyotp.TOTP(secret).now())

        for _ in range(4):  # four more wrong codes: not locked
            with pytest.raises(InvalidTOTPCodeError):
                await totp_factor.authenticate(subject, "000000x")
        with pytest.raises(InvalidTOTPCodeError):  # the fifth locks
            await totp_factor.authenticate(subject, "000000x")
        with pytest.raises(TOTPLockedError):
            await totp_factor.authenticate(subject, "000000x")

    async def test_a_right_fifth_code_locks_nothing(
        self, subject_storage: MockStorage[MockTOTPSubject]
    ) -> None:
        """It used to lock and send "account locked" before being checked."""
        locked: list[str] = []

        class Notifier:
            async def on_lockout(self, subject_id: str, **_: object) -> None:
                locked.append(subject_id)

        lockout = LockoutManager(
            LockoutConfig(max_failed_attempts=5), InMemoryRateLimitStore(), Notifier()
        )
        factor = TOTPFactor(
            config=TOTPConfig(), subject_repository=subject_storage, lockout=lockout
        )
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1", email="user@example.com", totp_secret=secret, totp_enabled=True
        )
        for _ in range(4):
            with pytest.raises(InvalidTOTPCodeError):
                await factor.authenticate(subject, "000000x")

        assert await factor.authenticate(subject, pyotp.TOTP(secret).now())
        assert locked == []
        assert not (await lockout.is_locked("totp:user1")).is_locked

    async def test_authenticate_invalid_code(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.authenticate(subject, "000000")

    async def test_authenticate_not_enabled(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=None,
            totp_enabled=False,
            totp_confirmed_at=None,
        )

        with pytest.raises(TOTPNotEnabledError):
            await totp_factor.authenticate(subject, "123456")


@pytest.mark.anyio
class TestBackupCodes:
    """Tests for backup code functionality."""

    async def test_use_backup_code_success(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Create a backup code
        code = "ABCD1234"
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash(code),
            used_at=None,
            created_at=datetime.now(UTC),
        )

        result = await totp_factor.use_backup_code(subject, code)
        assert result is True

        # Code should be marked as used
        codes = await backup_code_storage.get_many_by(subject_id="user1")
        assert codes[0].used_at is not None

    async def test_use_backup_code_with_dashes(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Create a backup code (stored without dashes)
        code = "ABCD1234"
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash(code),
            used_at=None,
            created_at=datetime.now(UTC),
        )

        # Use code with dashes (should still work)
        result = await totp_factor.use_backup_code(subject, "ABCD-1234")
        assert result is True

    async def test_use_backup_code_already_used(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Create an already used backup code
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash("ABCD1234"),
            used_at=datetime.now(UTC),
            created_at=datetime.now(UTC),
        )

        with pytest.raises(InvalidBackupCodeError):
            await totp_factor.use_backup_code(subject, "ABCD1234")

    async def test_use_backup_code_invalid(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        with pytest.raises(InvalidBackupCodeError):
            await totp_factor.use_backup_code(subject, "INVALID")

    async def test_a_code_hash_no_hasher_reads_matches_nothing(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        lockout: LockoutManager,
    ) -> None:
        factor = TOTPFactor(
            config=TOTPConfig(),
            subject_repository=subject_storage,
            backup_code_repository=backup_code_storage,
            hasher=PasswordHash.recommended(),
            lockout=lockout,
        )
        subject = await subject_storage.create(
            id="user1", email="user@example.com", totp_enabled=True
        )
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash="ab12$cd34",
            used_at=None,
            created_at=datetime.now(UTC),
        )

        with pytest.raises(InvalidBackupCodeError):
            await factor.use_backup_code(subject, "ABCD1234")

    async def test_regenerate_backup_codes(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Generate codes
        codes = await totp_factor.regenerate_backup_codes(subject)
        assert len(codes) == 5

        # Check they're stored
        stored = await backup_code_storage.get_many_by(subject_id="user1")
        assert len(stored) == 5


@pytest.mark.anyio
class TestVerify:
    """A TOTP code or a backup code, from one field."""

    @pytest.fixture
    async def subject(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
    ) -> MockTOTPSubject:
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash("ABCD1234"),
            used_at=None,
            created_at=datetime.now(UTC),
        )
        return await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=pyotp.random_base32(),
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

    async def test_either_kind_of_code_passes_once(
        self, subject: MockTOTPSubject, totp_factor: TOTPFactor[MockTOTPSubject]
    ) -> None:
        assert subject.totp_secret is not None
        assert await totp_factor.verify(subject, pyotp.TOTP(subject.totp_secret).now())
        assert await totp_factor.verify(subject, "ABCD1234")

        with pytest.raises(InvalidTOTPCodeError):
            await totp_factor.verify(subject, "ABCD1234")

    async def test_a_wrong_code_counts_once(
        self, subject: MockTOTPSubject, totp_factor: TOTPFactor[MockTOTPSubject]
    ) -> None:
        """Checking the two kinds in turn would count each wrong code twice."""
        for _ in range(4):
            with pytest.raises(InvalidTOTPCodeError):
                await totp_factor.verify(subject, "000000")

        assert await totp_factor.verify(subject, "ABCD1234")

    async def test_the_limit_still_holds(
        self, subject: MockTOTPSubject, totp_factor: TOTPFactor[MockTOTPSubject]
    ) -> None:
        for _ in range(5):
            with pytest.raises(InvalidTOTPCodeError):
                await totp_factor.verify(subject, "000000")

        with pytest.raises(TOTPLockedError):
            await totp_factor.verify(subject, "ABCD1234")


@pytest.mark.anyio
class TestDisable:
    """Tests for disabling TOTP."""

    async def test_disable_totp(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        secret = pyotp.random_base32()
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=secret,
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Create a backup code
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash("ABCD1234"),
            used_at=None,
            created_at=datetime.now(UTC),
        )

        updated = await totp_factor.disable(subject)

        assert updated.totp_enabled is False
        assert updated.totp_secret is None
        assert updated.totp_confirmed_at is None

        # Backup codes should be deleted
        codes = await backup_code_storage.get_many_by(subject_id="user1")
        assert len(codes) == 0


@pytest.mark.anyio
class TestRemainingBackupCodes:
    """Tests for getting remaining backup codes count."""

    async def test_get_remaining_count(
        self,
        subject_storage: MockStorage[MockTOTPSubject],
        backup_code_storage: MockStorage[MockBackupCode],
        hasher: MockHasher,
        totp_factor: TOTPFactor[MockTOTPSubject],
    ) -> None:
        subject = await subject_storage.create(
            id="user1",
            email="user@example.com",
            totp_secret=pyotp.random_base32(),
            totp_enabled=True,
            totp_confirmed_at=datetime.now(UTC),
        )

        # Create some backup codes, some used
        await backup_code_storage.create(
            id="code1",
            subject_id="user1",
            code_hash=hasher.hash("CODE1"),
            used_at=None,
            created_at=datetime.now(UTC),
        )
        await backup_code_storage.create(
            id="code2",
            subject_id="user1",
            code_hash=hasher.hash("CODE2"),
            used_at=datetime.now(UTC),  # Used
            created_at=datetime.now(UTC),
        )
        await backup_code_storage.create(
            id="code3",
            subject_id="user1",
            code_hash=hasher.hash("CODE3"),
            used_at=None,
            created_at=datetime.now(UTC),
        )

        count = await totp_factor.get_remaining_backup_codes_count(subject)
        assert count == 2  # Only unused codes


def test_factor_needs_pyotp(
    monkeypatch: pytest.MonkeyPatch, subject_storage: MockStorage[MockTOTPSubject]
) -> None:
    monkeypatch.setitem(sys.modules, "pyotp", None)  # import fails

    with pytest.raises(TOTPError, match="pyotp is required"):
        TOTPFactor(config=TOTPConfig(), subject_repository=subject_storage)


@pytest.mark.anyio
async def test_the_configured_algorithm_is_used(
    subject_storage: MockStorage[MockTOTPSubject],
) -> None:
    """It was read from the configuration and never given to pyotp."""
    factor = TOTPFactor(
        config=TOTPConfig(algorithm="SHA256"),
        subject_repository=subject_storage,
        lockout=LockoutManager(LockoutConfig(), InMemoryRateLimitStore()),
    )
    secret = pyotp.random_base32()
    subject = await subject_storage.create(
        id="user1", email="user@example.com", totp_secret=secret, totp_enabled=True
    )

    with pytest.raises(InvalidTOTPCodeError):  # a SHA-1 code
        await factor.authenticate(subject, pyotp.TOTP(secret).now())
    assert await factor.authenticate(
        subject, pyotp.TOTP(secret, digest=hashlib.sha256).now()
    )


def test_an_unknown_algorithm_is_refused() -> None:
    with pytest.raises(ValueError, match="MD5"):
        TOTPConfig(algorithm="MD5")
