"""Integration tests for WebAuthn factor with SQLAlchemy storage.

Tests the WebAuthnFactor with real database storage for credentials and challenges.
Note: Full WebAuthn flows require browser interaction, so we primarily test
storage operations and challenge management.
"""

from __future__ import annotations

import dataclasses
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm.attributes import set_committed_value

from neozen.core.factors.webauthn import (
    WebAuthnAuthenticationError,
    WebAuthnConfig,
    WebAuthnCredentialNotFoundError,
    WebAuthnFactor,
)
from neozen.core.repository import DoesNotExist
from neozen.storage.sqlalchemy.models import (
    Subject,
)
from neozen.storage.sqlalchemy.repositories import (
    SubjectRepository,
    WebAuthnChallengeRepository,
    WebAuthnCredentialRepository,
)

from .soft_authenticator import SoftAuthenticator

# Skip if webauthn is not installed
pytest.importorskip("webauthn")


@pytest.fixture
async def session(async_engine):
    """Create async session for tests."""
    session_maker = async_sessionmaker(
        async_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_maker() as session:
        yield session


@pytest.fixture
def subject_repo(session: AsyncSession) -> SubjectRepository:
    """Create subject repository."""
    return SubjectRepository(session=session)


@pytest.fixture
def credential_repo(session: AsyncSession) -> WebAuthnCredentialRepository:
    """Create credential repository."""
    return WebAuthnCredentialRepository(session=session)


@pytest.fixture
def challenge_repo(session: AsyncSession) -> WebAuthnChallengeRepository:
    """Create challenge repository."""
    return WebAuthnChallengeRepository(session=session)


@pytest.fixture
def webauthn_config() -> WebAuthnConfig:
    """Create WebAuthn configuration."""
    return WebAuthnConfig(
        rp_id="localhost",
        rp_name="Test App",
        origin="http://localhost:8000",
        challenge_timeout=timedelta(minutes=5),
    )


@pytest.fixture
def webauthn_factor(
    webauthn_config: WebAuthnConfig,
    credential_repo: WebAuthnCredentialRepository,
    challenge_repo: WebAuthnChallengeRepository,
) -> WebAuthnFactor:
    """Create WebAuthn factor."""
    return WebAuthnFactor(
        config=webauthn_config,
        credential_repository=credential_repo,
        challenge_repository=challenge_repo,
        id_generator=lambda: secrets.token_hex(16),
    )


@pytest.fixture
async def subject(subject_repo: SubjectRepository) -> Subject:
    """Create a test subject."""
    return await subject_repo.create(
        id=secrets.token_hex(16),
        email="test@example.com",
        hashed_password=None,
        is_active=True,
        is_verified=False,
    )


@pytest.mark.anyio
class TestWebAuthnRegistrationChallenge:
    """Tests for WebAuthn registration challenge generation."""

    async def test_begin_registration_returns_options(
        self, webauthn_factor: WebAuthnFactor, subject: Subject
    ) -> None:
        """Test that begin_registration returns options."""
        options = await webauthn_factor.begin_registration(subject)

        assert options is not None
        assert options.challenge is not None
        assert "rp" in options.options_json
        assert options.options_json["rp"]["id"] == "localhost"
        assert options.options_json["rp"]["name"] == "Test App"

    async def test_begin_registration_stores_challenge(
        self,
        webauthn_factor: WebAuthnFactor,
        challenge_repo: WebAuthnChallengeRepository,
        subject: Subject,
    ) -> None:
        """Test that registration challenge is stored in database."""
        await webauthn_factor.begin_registration(subject)

        challenges = await challenge_repo.get_many_by(subject_id=subject.id)
        assert len(challenges) == 1
        assert challenges[0].operation == "registration"

    async def test_begin_registration_excludes_existing_credentials(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test that existing credentials are excluded from registration."""
        # Create existing credential
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="ZXhpc3RpbmctY3JlZC1pZA",  # base64url encoded
            public_key="public-key-data",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Existing Key",
        )

        options = await webauthn_factor.begin_registration(subject)

        assert "excludeCredentials" in options.options_json
        assert len(options.options_json["excludeCredentials"]) == 1


@pytest.mark.anyio
class TestWebAuthnAuthenticationChallenge:
    """Tests for WebAuthn authentication challenge generation."""

    async def test_begin_authentication_returns_options(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test that begin_authentication returns options."""
        # Create a credential first
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="Y3JlZC1pZC0xMjM",  # base64url encoded
            public_key="public-key-data",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Test Key",
        )

        options = await webauthn_factor.begin_authentication(subject)

        assert options is not None
        assert options.challenge is not None
        assert "allowCredentials" in options.options_json

    async def test_begin_authentication_stores_challenge(
        self,
        webauthn_factor: WebAuthnFactor,
        challenge_repo: WebAuthnChallengeRepository,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test that authentication challenge is stored in database."""
        # Create a credential
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="Y3JlZC1pZC0xMjM",
            public_key="public-key-data",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Test Key",
        )

        await webauthn_factor.begin_authentication(subject)

        challenges = await challenge_repo.get_many_by(subject_id=subject.id)
        assert len(challenges) == 1
        assert challenges[0].operation == "authentication"

    async def test_begin_authentication_includes_allowed_credentials(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test that allowed credentials are included in options."""
        # Create multiple credentials
        for i in range(3):
            await credential_repo.create(
                id=secrets.token_hex(16),
                subject_id=subject.id,
                credential_id=f"Y3JlZC1pZC17aX0{i}",  # base64url-like
                public_key="public-key-data",
                sign_count=0,
                transports="internal,usb",
                device_type="platform",
                backed_up=False,
                name=f"Key {i}",
            )

        options = await webauthn_factor.begin_authentication(subject)

        assert len(options.options_json["allowCredentials"]) == 3


@pytest.mark.anyio
class TestWebAuthnCredentialManagement:
    """Tests for credential CRUD operations."""

    async def test_list_credentials(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test listing credentials for a subject."""
        # Create credentials
        for i in range(2):
            await credential_repo.create(
                id=secrets.token_hex(16),
                subject_id=subject.id,
                credential_id=f"Y3JlZC17aX0{i}",
                public_key="public-key",
                sign_count=0,
                transports="internal",
                device_type="platform",
                backed_up=False,
                name=f"Key {i}",
            )

        credentials = await webauthn_factor.list_credentials(subject)
        assert len(credentials) == 2

    async def test_delete_credential(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test deleting a credential."""
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="dG8tZGVsZXRl",
            public_key="public-key",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="To Delete",
        )

        await webauthn_factor.delete_credential(subject, "dG8tZGVsZXRl")

        credentials = await credential_repo.get_many_by(subject_id=subject.id)
        assert len(credentials) == 0

    async def test_delete_nonexistent_credential_raises(
        self, webauthn_factor: WebAuthnFactor, subject: Subject
    ) -> None:
        """Test deleting nonexistent credential raises error."""
        with pytest.raises(WebAuthnCredentialNotFoundError):
            await webauthn_factor.delete_credential(subject, "nonexistent")

    async def test_delete_credential_wrong_subject_raises(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject_repo: SubjectRepository,
        subject: Subject,
    ) -> None:
        """Test deleting another subject's credential raises error."""
        # Create another subject
        other_subject = await subject_repo.create(
            id=secrets.token_hex(16),
            email="other@example.com",
            hashed_password=None,
            is_active=True,
            is_verified=False,
        )

        # Create credential for first subject
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="b3duZWQtY3JlZA",
            public_key="public-key",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Owned",
        )

        # Try to delete with different subject
        with pytest.raises(WebAuthnCredentialNotFoundError):
            await webauthn_factor.delete_credential(other_subject, "b3duZWQtY3JlZA")


@pytest.mark.anyio
class TestWebAuthnRenameCredential:
    """Tests for renaming credentials."""

    async def test_rename_credential(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject: Subject,
    ) -> None:
        """Test renaming a credential."""
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="cmVuYW1lLWNyZWQ",
            public_key="public-key",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Old Name",
        )

        await webauthn_factor.rename_credential(subject, "cmVuYW1lLWNyZWQ", "New Name")

        cred = await credential_repo.get_one_by(credential_id="cmVuYW1lLWNyZWQ")
        assert cred.name == "New Name"

    async def test_rename_nonexistent_credential_raises(
        self, webauthn_factor: WebAuthnFactor, subject: Subject
    ) -> None:
        """Test renaming nonexistent credential raises error."""
        with pytest.raises(WebAuthnCredentialNotFoundError):
            await webauthn_factor.rename_credential(subject, "nonexistent", "New Name")


@pytest.mark.anyio
class TestWebAuthnIsolation:
    """Tests for credential isolation between subjects."""

    async def test_credentials_isolated_by_subject(
        self,
        webauthn_factor: WebAuthnFactor,
        credential_repo: WebAuthnCredentialRepository,
        subject_repo: SubjectRepository,
        subject: Subject,
    ) -> None:
        """Test that credentials are isolated per subject."""
        # Create another subject
        other_subject = await subject_repo.create(
            id=secrets.token_hex(16),
            email="other@example.com",
            hashed_password=None,
            is_active=True,
            is_verified=False,
        )

        # Create credentials for both
        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=subject.id,
            credential_id="Y3JlZC0x",
            public_key="key-1",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Key 1",
        )

        await credential_repo.create(
            id=secrets.token_hex(16),
            subject_id=other_subject.id,
            credential_id="Y3JlZC0y",
            public_key="key-2",
            sign_count=0,
            transports="internal",
            device_type="platform",
            backed_up=False,
            name="Key 2",
        )

        # Each subject should only see their own
        creds1 = await webauthn_factor.list_credentials(subject)
        creds2 = await webauthn_factor.list_credentials(other_subject)

        assert len(creds1) == 1
        assert creds1[0].credential_id == "Y3JlZC0x"

        assert len(creds2) == 1
        assert creds2[0].credential_id == "Y3JlZC0y"


@pytest.mark.anyio
class TestWebAuthnChallengeRepository:
    """Tests for challenge repository operations."""

    async def test_challenge_stored_with_expiration(
        self,
        challenge_repo: WebAuthnChallengeRepository,
        subject: Subject,
    ) -> None:
        """Test that challenge is stored with expiration time."""
        expires_at = datetime.now(UTC) + timedelta(minutes=5)

        challenge = await challenge_repo.create(
            id=secrets.token_hex(16),
            challenge="test-challenge-value",
            subject_id=subject.id,
            operation="registration",
            expires_at=expires_at,
        )

        assert challenge.expires_at is not None
        stored = await challenge_repo.get_one_by(challenge="test-challenge-value")
        assert stored.operation == "registration"

    async def test_challenge_deleted(
        self,
        challenge_repo: WebAuthnChallengeRepository,
        subject: Subject,
    ) -> None:
        """Test that challenge can be deleted."""
        challenge = await challenge_repo.create(
            id=secrets.token_hex(16),
            challenge="to-delete",
            subject_id=subject.id,
            operation="authentication",
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )

        await challenge_repo.delete(challenge)

        with pytest.raises(DoesNotExist):
            await challenge_repo.get_one_by(challenge="to-delete")


@pytest.mark.anyio
class TestPasskeyRoundTrip:
    """Register a passkey and sign in with it, against SQLite."""

    @pytest.fixture
    def authenticator(self, webauthn_config: WebAuthnConfig) -> SoftAuthenticator:
        return SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)

    async def test_register_then_sign_in(
        self,
        webauthn_factor: WebAuthnFactor,
        subject: Subject,
        authenticator: SoftAuthenticator,
    ) -> None:
        options = await webauthn_factor.begin_registration(subject)
        await webauthn_factor.complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )

        login = await webauthn_factor.begin_authentication(subject)
        subject_id, _ = await webauthn_factor.complete_authentication(
            authenticator.sign_in(login.challenge), login.challenge
        )

        assert subject_id == subject.id

    async def test_registration_restarted_in_another_tab(
        self,
        webauthn_factor: WebAuthnFactor,
        subject: Subject,
        authenticator: SoftAuthenticator,
    ) -> None:
        first = await webauthn_factor.begin_registration(subject)
        await webauthn_factor.begin_registration(subject)

        credential = await webauthn_factor.complete_registration(
            subject, "laptop", authenticator.register(first.challenge)
        )

        assert credential.subject_id == subject.id

    async def test_forged_signature_is_refused(
        self,
        webauthn_factor: WebAuthnFactor,
        subject: Subject,
        authenticator: SoftAuthenticator,
        webauthn_config: WebAuthnConfig,
    ) -> None:
        options = await webauthn_factor.begin_registration(subject)
        await webauthn_factor.complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )
        impostor = SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)
        impostor.credential_id = authenticator.credential_id  # other key

        login = await webauthn_factor.begin_authentication(subject)
        with pytest.raises(WebAuthnAuthenticationError):
            await webauthn_factor.complete_authentication(
                impostor.sign_in(login.challenge), login.challenge
            )

    async def test_required_user_verification_is_enforced(
        self,
        credential_repo: WebAuthnCredentialRepository,
        challenge_repo: WebAuthnChallengeRepository,
        webauthn_factor: WebAuthnFactor,
        webauthn_config: WebAuthnConfig,
        subject: Subject,
        authenticator: SoftAuthenticator,
    ) -> None:
        strict = WebAuthnFactor(
            config=dataclasses.replace(webauthn_config, user_verification="required"),
            credential_repository=credential_repo,
            challenge_repository=challenge_repo,
        )
        options = await strict.begin_registration(subject)
        await strict.complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )

        authenticator.user_verified = False  # a stolen key, no PIN
        login = await strict.begin_authentication(subject)
        with pytest.raises(WebAuthnAuthenticationError):
            await strict.complete_authentication(
                authenticator.sign_in(login.challenge), login.challenge
            )

    async def test_second_factor_takes_only_the_subjects_passkey(
        self,
        webauthn_factor: WebAuthnFactor,
        webauthn_config: WebAuthnConfig,
        subject: Subject,
        subject_repo: SubjectRepository,
        authenticator: SoftAuthenticator,
    ) -> None:
        attacker = await subject_repo.create(
            id="attacker", email="attacker@example.com", is_active=True
        )
        own = SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)
        options = await webauthn_factor.begin_registration(attacker)
        await webauthn_factor.complete_registration(
            attacker, "own", own.register(options.challenge)
        )

        login = await webauthn_factor.begin_authentication(subject)
        with pytest.raises(WebAuthnAuthenticationError):
            await webauthn_factor.complete_authentication(
                own.sign_in(login.challenge), login.challenge
            )

    async def test_a_failed_attempt_spends_the_challenge(
        self,
        webauthn_factor: WebAuthnFactor,
        subject: Subject,
        authenticator: SoftAuthenticator,
        webauthn_config: WebAuthnConfig,
    ) -> None:
        options = await webauthn_factor.begin_registration(subject)
        await webauthn_factor.complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )
        impostor = SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)
        impostor.credential_id = authenticator.credential_id

        login = await webauthn_factor.begin_authentication(subject)
        with pytest.raises(WebAuthnAuthenticationError):
            await webauthn_factor.complete_authentication(
                impostor.sign_in(login.challenge), login.challenge
            )
        with pytest.raises(WebAuthnAuthenticationError):
            await webauthn_factor.complete_authentication(
                authenticator.sign_in(login.challenge), login.challenge
            )


@pytest.mark.anyio
async def test_a_sign_in_that_read_an_older_count_keeps_the_higher(
    session_factory: async_sessionmaker[AsyncSession], webauthn_config: WebAuthnConfig
) -> None:
    """Two sign-ins read count 0; the one with count 2 wrote first, and the
    one with count 1, checked against the 0 it read, wrote over it. It is
    refused now, as it would have been had it read the 2."""
    authenticator = SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)

    def factor(session: AsyncSession, credentials: type = WebAuthnCredentialRepository):
        return WebAuthnFactor(
            config=webauthn_config,
            credential_repository=credentials(session=session),
            challenge_repository=WebAuthnChallengeRepository(session=session),
        )

    async with session_factory() as session:
        subject = await SubjectRepository(session=session).create(
            id="s1", email="s1@example.com", is_active=True
        )
        options = await factor(session).begin_registration(subject)
        await factor(session).complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )
        logins = [await factor(session).begin_authentication(subject) for _ in "12"]
        await session.commit()
    first, second = (authenticator.sign_in(login.challenge) for login in logins)
    async with session_factory() as session:
        await factor(session).complete_authentication(second, logins[1].challenge)
        await session.commit()

    class ReadBeforeTheOther(WebAuthnCredentialRepository):
        async def get_one_by(self, **filters: Any) -> Any:
            credential = await super().get_one_by(**filters)
            set_committed_value(credential, "sign_count", 0)
            return credential

    async with session_factory() as session:
        with pytest.raises(WebAuthnAuthenticationError, match="sign count"):
            await factor(session, ReadBeforeTheOther).complete_authentication(
                first, logins[0].challenge
            )
        await session.commit()

    async with session_factory() as session:
        stored = await WebAuthnCredentialRepository(session=session).get_one_by(
            subject_id="s1"
        )
    assert stored.sign_count == 2


@pytest.mark.anyio
async def test_a_clones_assertion_with_the_same_count_is_refused(
    session_factory: async_sessionmaker[AsyncSession], webauthn_config: WebAuthnConfig
) -> None:
    """Both read count 0 and both passed: the second's count did not go up."""
    authenticator = SoftAuthenticator(webauthn_config.rp_id, webauthn_config.origin)

    def factor(session: AsyncSession, credentials: type = WebAuthnCredentialRepository):
        return WebAuthnFactor(
            config=webauthn_config,
            credential_repository=credentials(session=session),
            challenge_repository=WebAuthnChallengeRepository(session=session),
        )

    async with session_factory() as session:
        subject = await SubjectRepository(session=session).create(
            id="s1", email="s1@example.com", is_active=True
        )
        options = await factor(session).begin_registration(subject)
        await factor(session).complete_registration(
            subject, "laptop", authenticator.register(options.challenge)
        )
        logins = [await factor(session).begin_authentication(subject) for _ in "12"]
        await session.commit()
    genuine = authenticator.sign_in(logins[0].challenge)
    authenticator.sign_count = 0  # the clone's copy of the counter
    clone = authenticator.sign_in(logins[1].challenge)
    async with session_factory() as session:
        await factor(session).complete_authentication(genuine, logins[0].challenge)
        await session.commit()

    class ReadBeforeTheOther(WebAuthnCredentialRepository):
        async def get_one_by(self, **filters: Any) -> Any:
            credential = await super().get_one_by(**filters)
            set_committed_value(credential, "sign_count", 0)
            return credential

    async with session_factory() as session:
        with pytest.raises(WebAuthnAuthenticationError, match="sign count"):
            await factor(session, ReadBeforeTheOther).complete_authentication(
                clone, logins[1].challenge
            )
