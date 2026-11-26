"""SessionService on in-memory storage."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest

from neozen.core.crypto import get_token_hash
from neozen.core.session import (
    SessionExpiredError,
    SessionNotFoundError,
    SessionRevokedError,
    SessionService,
)
from neozen.core.session.service import DEFAULT_SESSION_LIFETIME
from tests.conftest import MockStorage

KEY = "secret"


@dataclasses.dataclass
class Session:
    token_hash: str
    subject_id: str
    ip_address: str | None
    user_agent: str | None
    created_at: datetime
    expires_at: datetime
    last_activity_at: datetime
    revoked_at: datetime | None


@pytest.fixture
def storage() -> MockStorage[Session]:
    return MockStorage(Session, [])


def _service(
    storage: MockStorage[Session],
    *,
    lifetime: timedelta = DEFAULT_SESSION_LIFETIME,
    inactivity_timeout: timedelta | None = None,
    max_sessions_per_subject: int | None = None,
) -> SessionService[Session]:
    return SessionService(
        storage,
        KEY,
        lifetime=lifetime,
        inactivity_timeout=inactivity_timeout,
        max_sessions_per_subject=max_sessions_per_subject,
    )


async def _session(storage: MockStorage[Session], token: str) -> Session:
    return await storage.get_one_by(token_hash=get_token_hash(token, key=KEY))


@pytest.mark.anyio
class TestValidate:
    async def test_a_new_session_validates(self, storage: MockStorage[Session]) -> None:
        service = _service(storage)
        token = await service.create_session("s1", ip_address="1.2.3.4")

        session = await service.validate_session(token)

        assert token.startswith("nz_session_")
        assert (session.subject_id, session.ip_address) == ("s1", "1.2.3.4")

    async def test_an_unknown_token_is_not_found(
        self, storage: MockStorage[Session]
    ) -> None:
        with pytest.raises(SessionNotFoundError):
            await _service(storage).validate_session("nz_session_nope")

    async def test_a_revoked_session_is_refused(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage)
        token = await service.create_session("s1")
        await service.revoke_session_by_token(token)

        with pytest.raises(SessionRevokedError):
            await service.validate_session(token)

    async def test_an_expired_session_is_refused(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage)
        token = await service.create_session("s1")
        session = await _session(storage, token)
        session.expires_at = datetime.now(UTC) - timedelta(seconds=1)

        with pytest.raises(SessionExpiredError):
            await service.validate_session(token)

    async def test_activity_slides_the_expiry_up_to_the_lifetime(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(
            storage, lifetime=timedelta(hours=2), inactivity_timeout=timedelta(hours=1)
        )
        token = await service.create_session("s1")
        session = await _session(storage, token)

        session.expires_at = datetime.now(UTC) + timedelta(seconds=60)
        await service.validate_session(token)
        assert session.expires_at > datetime.now(UTC) + timedelta(seconds=3500)

        session.created_at -= timedelta(seconds=7000)  # 200 s of lifetime left
        session.expires_at = datetime.now(UTC) + timedelta(seconds=60)
        await service.validate_session(token)
        assert session.expires_at < datetime.now(UTC) + timedelta(seconds=201)

    async def test_a_use_never_shortens_the_session(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(
            storage, lifetime=timedelta(hours=2), inactivity_timeout=timedelta(hours=1)
        )
        token = await service.create_session("s1")
        session = await _session(storage, token)
        session.expires_at = later = datetime.now(UTC) + timedelta(seconds=7000)

        await service.validate_session(token)

        assert session.expires_at == later

    async def test_without_a_window_a_session_lasts_its_lifetime(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage, lifetime=timedelta(hours=2))
        token = await service.create_session("s1")
        session = await _session(storage, token)
        expires_at = session.expires_at

        await service.validate_session(token)

        assert session.expires_at == expires_at
        assert expires_at - session.created_at == timedelta(seconds=7200)

    async def test_an_unused_session_expires_after_the_window(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(
            storage, lifetime=timedelta(days=30), inactivity_timeout=timedelta(days=1)
        )
        token = await service.create_session("s1")
        session = await _session(storage, token)

        # A day without requests ends it...
        assert session.expires_at - session.created_at == timedelta(days=1)
        # ...a request extends it a day, but never past 30 days after sign-in.
        session.created_at -= timedelta(days=29, hours=12)
        session.expires_at = datetime.now(UTC) + timedelta(hours=1)
        await service.validate_session(token)
        assert session.expires_at == session.created_at + timedelta(days=30)

    async def test_validating_without_activity_changes_nothing(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage)
        token = await service.create_session("s1")
        before = dataclasses.replace(await _session(storage, token))

        await service.validate_session(token, update_activity=False)

        assert await _session(storage, token) == before


@pytest.mark.anyio
class TestRevokeAndList:
    async def test_revoke_all_keeps_the_current_session(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage)
        current, other = [await service.create_session("s1") for _ in range(2)]
        await service.create_session("s2")

        revoked = await service.revoke_all_sessions(
            "s1", except_token_hash=get_token_hash(current, key=KEY)
        )

        assert revoked == 1
        await service.validate_session(current)
        with pytest.raises(SessionRevokedError):
            await service.validate_session(other)
        assert len(await service.list_sessions("s2")) == 1

    async def test_revoking_an_unknown_session_is_an_error(
        self, storage: MockStorage[Session]
    ) -> None:
        with pytest.raises(SessionNotFoundError):
            await _service(storage).revoke_session("no-such-hash")

    async def test_the_session_cap_ends_the_oldest(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage, max_sessions_per_subject=2)
        first = await service.create_session("s1")
        (await _session(storage, first)).created_at -= timedelta(minutes=1)
        second = await service.create_session("s1")
        third = await service.create_session("s1")

        with pytest.raises(SessionRevokedError):
            await service.validate_session(first)
        await service.validate_session(second)
        await service.validate_session(third)

    async def test_list_leaves_out_expired_and_revoked_unless_asked(
        self, storage: MockStorage[Session]
    ) -> None:
        service = _service(storage)
        live, expired, revoked = [await service.create_session("s1") for _ in range(3)]
        (await _session(storage, expired)).expires_at = datetime.now(UTC)
        await service.revoke_session_by_token(revoked)

        assert len(await service.list_sessions("s1")) == 1
        assert len(await service.list_sessions("s1", include_expired=True)) == 2
        everything = await service.list_sessions(
            "s1", include_expired=True, include_revoked=True
        )
        assert len(everything) == 3
        assert (await service.list_sessions("s1"))[0] == await _session(storage, live)
