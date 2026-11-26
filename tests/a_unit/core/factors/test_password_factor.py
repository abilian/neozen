"""Tests for password authentication factor."""

from __future__ import annotations

import dataclasses
import threading
import typing

import pytest
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

from neozen.core.crypto import FLASK_SECURITY_MARKER, FlaskSecurityHasher
from neozen.core.exceptions import InvalidRequestError
from neozen.core.factors.password import (
    InvalidCredentialsError,
    PasswordFactor,
    PasswordSubjectModel,
    create_password_factor,
)
from neozen.core.identifiers.base import IdentifierProtocol, InvalidIdentifierFormat
from tests.conftest import MockStorage


@dataclasses.dataclass
class MockPasswordSubject(PasswordSubjectModel):
    id: str
    username: str
    hashed_password: str | None
    is_active: bool = True


@dataclasses.dataclass
class HostUser:
    """A host model naming its flag `active` (BYOM)."""

    id: str
    username: str
    hashed_password: str | None
    active: bool = True


class CountingHasher:
    """Wraps a hasher and counts the expensive calls."""

    def __init__(self) -> None:
        self.inner = PasswordHash.recommended()
        self.calls: list[str] = []

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        self.calls.append("verify")
        return self.inner.verify_and_update(password, hash)

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        self.calls.append("hash")
        return self.inner.hash(password, salt=salt)


class MockIdentifier[S](IdentifierProtocol[S]):
    def __init__(self, storage: MockStorage[S]) -> None:
        self.storage = storage

    async def get_by_identifier(self, identifier: str) -> S:
        return await self.storage.get_one_by(username=identifier)

    async def parse_identifier(self, identifier: typing.Any) -> str:
        if not isinstance(identifier, str):
            raise InvalidIdentifierFormat
        return identifier

    async def verify_identifier(self, identifier: str) -> str:
        return identifier


@pytest.fixture
def storage() -> MockStorage[MockPasswordSubject]:
    return MockStorage(MockPasswordSubject, [])


@pytest.fixture
def identifier(
    storage: MockStorage[MockPasswordSubject],
) -> MockIdentifier[MockPasswordSubject]:
    return MockIdentifier(storage)


@pytest.fixture
def password_factor(
    storage: MockStorage[MockPasswordSubject],
    identifier: MockIdentifier[MockPasswordSubject],
) -> PasswordFactor[MockPasswordSubject]:
    return PasswordFactor(identifier, storage, PasswordHash.recommended())


@pytest.mark.anyio
class TestAuthenticate:
    @pytest.mark.parametrize(
        "payload",
        [
            {},
            {"identifier": "john"},
            {"password": "secret"},
        ],
    )
    async def test_invalid_request(
        self,
        payload: dict[str, typing.Any],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        with pytest.raises(InvalidRequestError):
            await password_factor.authenticate(payload)

    async def test_invalid_identifier(
        self, password_factor: PasswordFactor[MockPasswordSubject]
    ) -> None:
        with pytest.raises(InvalidRequestError):
            await password_factor.authenticate({
                "identifier": 123,
                "password": "secret",
            })

    async def test_not_existing_identifier(
        self, password_factor: PasswordFactor[MockPasswordSubject]
    ) -> None:
        with pytest.raises(InvalidCredentialsError):
            await password_factor.authenticate({
                "identifier": "john",
                "password": "secret",
            })

    async def test_a_hash_no_hasher_reads(
        self,
        storage: MockStorage[MockPasswordSubject],
        identifier: MockIdentifier[MockPasswordSubject],
    ) -> None:
        """A scheme the application dropped (here, PBKDF2 hex): refused as
        a wrong password, after a hash all the same."""
        hasher = CountingHasher()
        factor = PasswordFactor(identifier, storage, hasher)
        await storage.create(id="1", username="john", hashed_password="ab12$cd34")

        with pytest.raises(InvalidCredentialsError):
            await factor.authenticate({"identifier": "john", "password": "secret"})
        assert hasher.calls == ["verify", "hash"]

    async def test_not_set_hashed_password(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        await storage.create(id="1", username="john", hashed_password=None)

        with pytest.raises(InvalidCredentialsError):
            await password_factor.authenticate({
                "identifier": "john",
                "password": "secret",
            })

    async def test_invalid_password(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        hashed_password = password_factor.hasher.hash("password")
        await storage.create(id="1", username="john", hashed_password=hashed_password)

        with pytest.raises(InvalidCredentialsError):
            await password_factor.authenticate({
                "identifier": "john",
                "password": "wrong_password",
            })

    async def test_valid(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        hashed_password = password_factor.hasher.hash("password")
        await storage.create(id="1", username="john", hashed_password=hashed_password)

        subject = await password_factor.authenticate({
            "identifier": "john",
            "password": "password",
        })

        assert subject.id == "1"
        assert subject.hashed_password == hashed_password

    async def test_valid_hash_upgrade(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        # Create a password hash with weaker parameters
        hashed_password = Argon2Hasher(time_cost=1).hash("password")
        await storage.create(id="1", username="john", hashed_password=hashed_password)

        subject = await password_factor.authenticate({
            "identifier": "john",
            "password": "password",
        })

        assert subject.id == "1"
        # Hash should be upgraded
        assert subject.hashed_password != hashed_password


@pytest.mark.anyio
class TestBcryptMigration:
    """The two-hasher setup documented in the BYOM guide."""

    async def test_bcrypt_hash_verified_and_rehashed_to_argon2(
        self,
        storage: MockStorage[MockPasswordSubject],
        identifier: MockIdentifier[MockPasswordSubject],
    ) -> None:
        factor = PasswordFactor(
            identifier, storage, PasswordHash((Argon2Hasher(), BcryptHasher()))
        )
        legacy = BcryptHasher().hash("password")
        assert legacy.startswith("$2b$")
        await storage.create(id="1", username="john", hashed_password=legacy)

        with pytest.raises(InvalidCredentialsError):
            await factor.authenticate({"identifier": "john", "password": "nope"})
        assert (await storage.get_one_by(id="1")).hashed_password == legacy

        subject = await factor.authenticate({
            "identifier": "john",
            "password": "password",
        })
        assert subject.hashed_password is not None
        assert subject.hashed_password.startswith("$argon2id$")


# Made by Flask-Security-Too 5.8.3 (libpass 1.9.4, bcrypt 4.3.0, argon2-cffi
# 25.1.0) with SECURITY_PASSWORD_SALT="test-salt", from the NFKD form of the
# password, as its sign-in form does.
FLASK_SECURITY_HASHES = [
    (
        "password",
        (
            "$argon2id$v=19$m=65536,t=3,p=4$8P5/7x0jZAyh1LrX2tt7zw"
            "$OlScHLtQzyLWHYp0qzPqkzIDqEFXTwdrd7lxNRmFIGo"
        ),
    ),
    (
        "Ünïcødé ﬁ pass",
        (
            "$argon2id$v=19$m=65536,t=3,p=4$tDamVCqF0BoDoNT6f4/x/g"
            "$SZji67UvGt1mCuUtBABgzvqx/VVxQJE5Hlv2v9J+opE"
        ),
    ),
    ("password", "$2b$12$P3OmWxluCQqClVpR87SzGu4hoFGQ.XBkCLwIP9YxCMqmEdkSqUAs6"),
    (
        "Ünïcødé ﬁ pass",
        "$2b$12$2p9R/DMofXb17gFdOzxVOONnhRXGLpuxWUoYwJkki3oeHKb6qXKTS",
    ),
]


@pytest.mark.anyio
class TestFlaskSecurityMigration:
    @pytest.fixture
    def factor(
        self,
        storage: MockStorage[MockPasswordSubject],
        identifier: MockIdentifier[MockPasswordSubject],
    ) -> PasswordFactor[MockPasswordSubject]:
        hasher = PasswordHash((Argon2Hasher(), FlaskSecurityHasher("test-salt")))
        return PasswordFactor(identifier, storage, hasher)

    @pytest.mark.parametrize(("password", "legacy"), FLASK_SECURITY_HASHES)
    async def test_legacy_hash_verified_and_rehashed(
        self,
        factor: PasswordFactor[MockPasswordSubject],
        storage: MockStorage[MockPasswordSubject],
        password: str,
        legacy: str,
    ) -> None:
        marked = FLASK_SECURITY_MARKER + legacy
        await storage.create(id="1", username="john", hashed_password=marked)

        with pytest.raises(InvalidCredentialsError):
            await factor.authenticate({"identifier": "john", "password": "nope"})
        assert (await storage.get_one_by(id="1")).hashed_password == marked

        subject = await factor.authenticate({
            "identifier": "john",
            "password": password,
        })
        assert subject.hashed_password is not None
        assert subject.hashed_password.startswith("$argon2id$")
        assert Argon2Hasher().verify(password, subject.hashed_password)

    async def test_native_and_unknown_accounts_unaffected(
        self,
        factor: PasswordFactor[MockPasswordSubject],
        storage: MockStorage[MockPasswordSubject],
    ) -> None:
        native = Argon2Hasher().hash("password")
        await storage.create(id="1", username="john", hashed_password=native)

        for name, password in (("john", "nope"), ("nobody", "password")):
            with pytest.raises(InvalidCredentialsError):
                await factor.authenticate({"identifier": name, "password": password})
        subject = await factor.authenticate({
            "identifier": "john",
            "password": "password",
        })
        assert subject.hashed_password == native

    def test_unmarked_flask_security_hash_is_not_claimed(self) -> None:
        """No fallback: an unmarked hash goes to the native hasher alone."""
        password, legacy = FLASK_SECURITY_HASHES[0]
        assert not FlaskSecurityHasher.identify(legacy)
        assert not Argon2Hasher().verify(password, legacy)

    def test_nfkd_form_and_raw_form_both_verify(self) -> None:
        password, legacy = FLASK_SECURITY_HASHES[1]
        hasher = FlaskSecurityHasher("test-salt")
        marked = FLASK_SECURITY_MARKER + legacy
        assert hasher.verify(password, marked)
        assert hasher.verify("Ünïcødé fi pass", marked)  # ligature typed as "fi"

    def test_wrong_salt_fails(self) -> None:
        password, legacy = FLASK_SECURITY_HASHES[0]
        hasher = FlaskSecurityHasher("other-salt")
        assert not hasher.verify(password, FLASK_SECURITY_MARKER + legacy)

    def test_never_hashes(self) -> None:
        with pytest.raises(RuntimeError):
            FlaskSecurityHasher("test-salt").hash("password")


@pytest.mark.anyio
class TestInactiveSubject:
    async def test_inactive_subject_refused_like_wrong_password(
        self,
        storage: MockStorage[MockPasswordSubject],
        identifier: MockIdentifier[MockPasswordSubject],
    ) -> None:
        hasher = CountingHasher()
        factor = PasswordFactor(identifier, storage, hasher)
        weak = Argon2Hasher(time_cost=1).hash("password")  # would be upgraded
        await storage.create(
            id="1", username="john", hashed_password=weak, is_active=False
        )
        await storage.create(
            id="2", username="jane", hashed_password=hasher.inner.hash("password")
        )

        hasher.calls.clear()
        with pytest.raises(InvalidCredentialsError) as inactive:
            await factor.authenticate({"identifier": "john", "password": "password"})
        inactive_calls = list(hasher.calls)

        hasher.calls.clear()
        with pytest.raises(InvalidCredentialsError) as wrong:
            await factor.authenticate({"identifier": "jane", "password": "nope"})

        # Same error, same hashing work, no hash upgrade persisted.
        assert str(inactive.value) == str(wrong.value)
        assert inactive_calls == hasher.calls == ["verify"]
        assert (await storage.get_one_by(id="1")).hashed_password == weak

    async def test_configurable_active_attribute(self) -> None:
        storage = MockStorage(HostUser)
        hasher = PasswordHash.recommended()
        factor = create_password_factor(
            MockIdentifier(storage),
            storage,
            hasher,
            active_attribute="active",
        )
        await storage.create(
            id="1", username="john", hashed_password=hasher.hash("pw"), active=False
        )
        with pytest.raises(InvalidCredentialsError):
            await factor.authenticate({"identifier": "john", "password": "pw"})
        (await storage.get_one_by(id="1")).active = True
        assert (await factor.authenticate({"identifier": "john", "password": "pw"})).id

    async def test_missing_active_attribute_is_an_error(self) -> None:
        storage = MockStorage(HostUser)
        hasher = PasswordHash.recommended()
        factor = create_password_factor(
            MockIdentifier(storage),
            storage,
            hasher,
        )
        await storage.create(id="1", username="john", hashed_password=hasher.hash("pw"))
        with pytest.raises(AttributeError, match="is_active"):
            await factor.authenticate({"identifier": "john", "password": "pw"})


@pytest.mark.anyio
class TestEnroll:
    async def test_invalid_request(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        subject = await storage.create(id="1", username="john", hashed_password=None)
        with pytest.raises(InvalidRequestError):
            await password_factor.enroll(subject, {})

    async def test_valid(
        self,
        storage: MockStorage[MockPasswordSubject],
        password_factor: PasswordFactor[MockPasswordSubject],
    ) -> None:
        subject = await storage.create(id="1", username="john", hashed_password=None)

        updated_subject = await password_factor.enroll(
            subject, {"password": "password"}
        )

        assert updated_subject.id == "1"
        assert updated_subject.hashed_password is not None


class ThreadRecordingHasher(CountingHasher):
    """Records the thread each expensive call runs on."""

    def __init__(self) -> None:
        super().__init__()
        self.threads: list[threading.Thread] = []

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        self.threads.append(threading.current_thread())
        return super().verify_and_update(password, hash)

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        self.threads.append(threading.current_thread())
        return super().hash(password, salt=salt)


@pytest.mark.anyio
@pytest.mark.parametrize("username", ["john", "nobody"])
async def test_hashing_runs_off_the_event_loop(
    storage: MockStorage[MockPasswordSubject],
    identifier: MockIdentifier[MockPasswordSubject],
    username: str,
) -> None:
    """Hashing is slow on purpose: on the loop it would stall every request."""
    hasher = ThreadRecordingHasher()
    factor = PasswordFactor(identifier, storage, hasher)
    await storage.create(
        id="1", username="john", hashed_password=hasher.inner.hash("x")
    )

    with pytest.raises(InvalidCredentialsError):
        await factor.authenticate({"identifier": username, "password": "wrong"})

    assert hasher.threads
    assert threading.current_thread() not in hasher.threads
