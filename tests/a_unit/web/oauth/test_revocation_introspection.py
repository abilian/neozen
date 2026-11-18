"""Revocation (RFC 7009) and introspection (RFC 7662) are scoped to the caller."""

from __future__ import annotations

import typing
from datetime import UTC, datetime, timedelta

import pytest
from pwdlib import PasswordHash

from neozen.core.crypto import get_token_hash
from neozen.core.oauth import OAuthClientService, OAuthTokenService
from neozen.core.oauth.exceptions import TokenInvalidClientError
from neozen.web.oauth import IntrospectionEndpoint, RevocationEndpoint
from tests.a_unit.core.oauth.stubs import (
    MockOAuthAccessToken,
    MockOAuthAuthorizationCode,
    MockOAuthClient,
    MockOAuthRefreshToken,
)
from tests.conftest import MockStorage

pytestmark = pytest.mark.anyio

HASH_KEY = "hash-key"
SECRET = "rs-secret"
HASHER = PasswordHash.recommended()
REFRESH = "nz_rt_refresh"
TOKEN = "nz_at_alice"


@pytest.fixture
async def clients() -> MockStorage[MockOAuthClient]:
    storage = MockStorage(MockOAuthClient)
    await storage.create(client_id="app")  # public
    await storage.create(client_id="other")  # public
    for client_id in ("rs", "partner"):
        await storage.create(
            client_id=client_id,
            client_type="confidential",
            client_secret_hash=HASHER.hash(SECRET),
        )
    return storage


@pytest.fixture
async def access_tokens() -> MockStorage[MockOAuthAccessToken]:
    storage = MockStorage(MockOAuthAccessToken)
    now = datetime.now(UTC)
    await storage.create(
        token_hash=get_token_hash(TOKEN, key=HASH_KEY),
        client_id="app",
        subject_id="alice",
        scope="read",
        expires_at=now + timedelta(hours=1),
        created_at=now,
        revoked_at=None,
    )
    return storage


@pytest.fixture
async def refresh_tokens() -> MockStorage[MockOAuthRefreshToken]:
    storage = MockStorage(MockOAuthRefreshToken)
    now = datetime.now(UTC)
    await storage.create(
        token_hash=get_token_hash(REFRESH, key=HASH_KEY),
        client_id="app",
        subject_id="alice",
        scope="read",
        expires_at=now + timedelta(days=1),
        created_at=now,
        revoked_at=None,
        access_token_hash=get_token_hash(TOKEN, key=HASH_KEY),
    )
    return storage


@pytest.fixture
def services(
    clients: MockStorage[MockOAuthClient],
    access_tokens: MockStorage[MockOAuthAccessToken],
    refresh_tokens: MockStorage[MockOAuthRefreshToken],
) -> dict[str, typing.Any]:
    return {
        "client_service": OAuthClientService(clients, HASHER),
        "token_service": OAuthTokenService(
            clients,
            MockStorage(MockOAuthAuthorizationCode),
            access_tokens,
            refresh_tokens,
            HASH_KEY,
            subject_status=None,
        ),
    }


async def _revoked_at(storage: MockStorage[MockOAuthAccessToken]) -> datetime | None:
    [token] = await storage.get_many_by()
    return token.revoked_at


class TestRevocation:
    async def test_owner_revokes_its_token(
        self,
        services: dict[str, typing.Any],
        access_tokens: MockStorage[MockOAuthAccessToken],
    ) -> None:
        await RevocationEndpoint(**services)({"token": TOKEN}, client_id="app")
        assert await _revoked_at(access_tokens) is not None

    async def test_other_client_cannot_revoke(
        self,
        services: dict[str, typing.Any],
        access_tokens: MockStorage[MockOAuthAccessToken],
    ) -> None:
        # Still a success response (RFC 7009 §2.2), but nothing changes.
        await RevocationEndpoint(**services)({"token": TOKEN}, client_id="other")
        assert await _revoked_at(access_tokens) is None

    @pytest.mark.parametrize("hint", [None, "access_token", "refresh_token"])
    async def test_a_hint_never_leaves_the_token_alive(
        self,
        services: dict[str, typing.Any],
        access_tokens: MockStorage[MockOAuthAccessToken],
        refresh_tokens: MockStorage[MockOAuthRefreshToken],
        hint: str | None,
    ) -> None:
        payload = {"token": TOKEN, **({"token_type_hint": hint} if hint else {})}
        await RevocationEndpoint(**services)(payload, client_id="app")
        assert await _revoked_at(access_tokens) is not None

        payload["token"] = REFRESH
        await RevocationEndpoint(**services)(payload, client_id="app")
        [refresh] = await refresh_tokens.get_many_by()
        assert refresh.revoked_at is not None

    async def test_revoking_a_refresh_token_revokes_its_access_token(
        self,
        services: dict[str, typing.Any],
        access_tokens: MockStorage[MockOAuthAccessToken],
    ) -> None:
        await RevocationEndpoint(**services)({"token": REFRESH}, client_id="app")
        assert await _revoked_at(access_tokens) is not None


class TestIntrospection:
    @pytest.mark.parametrize("hint", ["access_token", "refresh_token"])
    async def test_a_wrong_hint_still_finds_the_token(
        self, services: dict[str, typing.Any], hint: str
    ) -> None:
        for token in (TOKEN, REFRESH):
            response = await IntrospectionEndpoint(**services, introspectors={"rs"})(
                {"token": token, "token_type_hint": hint},
                client_id="rs",
                client_secret=SECRET,
            )
            assert response.active

    async def test_a_refresh_token_stops_being_active_once_revoked(
        self, services: dict[str, typing.Any]
    ) -> None:
        await RevocationEndpoint(**services)({"token": REFRESH}, client_id="app")
        response = await IntrospectionEndpoint(**services, introspectors={"rs"})(
            {"token": REFRESH}, client_id="rs", client_secret=SECRET
        )
        assert not response.active

    async def test_confidential_client_introspects(
        self, services: dict[str, typing.Any]
    ) -> None:
        response = await IntrospectionEndpoint(**services, introspectors={"rs"})(
            {"token": TOKEN}, client_id="rs", client_secret=SECRET
        )
        assert response.active
        assert response.sub == "alice"
        assert response.token_type == "Bearer"

    async def test_a_client_not_listed_sees_its_own_tokens_only(
        self,
        services: dict[str, typing.Any],
        access_tokens: MockStorage[MockOAuthAccessToken],
    ) -> None:
        """Any confidential client used to read any token's subject and scope."""
        now = datetime.now(UTC)
        await access_tokens.create(
            token_hash=get_token_hash("nz_at_partner", key=HASH_KEY),
            client_id="partner",
            subject_id="bob",
            scope="read",
            expires_at=now + timedelta(hours=1),
            created_at=now,
            revoked_at=None,
        )
        endpoint = IntrospectionEndpoint(**services, introspectors={"rs"})

        others = await endpoint(
            {"token": TOKEN}, client_id="partner", client_secret=SECRET
        )
        own = await endpoint(
            {"token": "nz_at_partner"}, client_id="partner", client_secret=SECRET
        )

        assert others.to_dict() == {"active": False}
        assert own.active

    async def test_public_client_is_refused(
        self, services: dict[str, typing.Any]
    ) -> None:
        with pytest.raises(TokenInvalidClientError):
            await IntrospectionEndpoint(**services, introspectors={"rs"})(
                {"token": TOKEN}, client_id="app"
            )

    async def test_wrong_secret_is_refused(
        self, services: dict[str, typing.Any]
    ) -> None:
        with pytest.raises(TokenInvalidClientError):
            await IntrospectionEndpoint(**services, introspectors={"rs"})(
                {"token": TOKEN}, client_id="rs", client_secret="wrong"
            )
