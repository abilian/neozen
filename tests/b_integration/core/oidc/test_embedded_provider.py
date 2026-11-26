"""The OAuth/OIDC provider services as a host application embeds them.

No session middleware and no NeoZen subject table: the host signs the
user in itself and hands the services a subject. Runs on NeoZen's real
SQLAlchemy OAuth repositories.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import AsyncIterator
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import jwt
import pytest
from litestar import Litestar, Request, Response
from litestar.response import Redirect
from pwdlib import PasswordHash
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import ASGIApp

from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.exceptions import (
    ClientNotFoundError,
    TokenInvalidClientError,
    TokenInvalidGrantError,
)
from neozen.core.oauth.services import OAuthTokenService
from neozen.core.oidc import IDTokenGenerator, InMemoryKeyManager, SubjectClaims
from neozen.core.subject import Subject
from neozen.ext.litestar.oauth import create_oauth_router
from neozen.storage.sqlalchemy.oauth_models import (
    OAuthAccessToken,
    OAuthAuthorizationCode,
    OAuthClient,
    OAuthGrant,
    OAuthRefreshToken,
)
from neozen.storage.sqlalchemy.oauth_repositories import (
    OAuthAccessTokenRepository,
    OAuthAuthorizationCodeRepository,
    OAuthClientRepository,
    OAuthGrantRepository,
    OAuthRefreshTokenRepository,
)
from neozen.web.oauth import (
    AuthorizationEndpoint,
    AuthorizationResponse,
    TokenEndpoint,
)
from neozen.web.oidc import UserInfoEndpoint
from tests.conftest import RepositoryWrapper

ISSUER = "https://hop3.example.com"
REDIRECT_URI = "https://app.example.com/callback"
HASH_KEY = "embedded-provider-test-key"


@dataclass
class HostUser(Subject):
    """Stands for the host's own user row (not a NeoZen subject)."""

    id: str


class HostClaims:
    """A host claims provider adding a `groups` claim that depends on the client."""

    async def get_claims(
        self, subject_id: str, scopes: list[str], *, client_id: str
    ) -> SubjectClaims:
        return SubjectClaims(
            sub=subject_id,
            email=f"user{subject_id}@example.com",
            email_verified=True,
            extra={"groups": [f"{client_id}:admin"]},
        )


class HostStatus:
    """The host's account-enabled flags, by subject id."""

    def __init__(self) -> None:
        self.disabled: set[str] = set()
        self.kept_out: set[tuple[str, str]] = set()  # (subject, client)

    async def is_active(self, subject_id: str, *, client_id: str) -> bool:
        return (
            subject_id not in self.disabled
            and (subject_id, client_id) not in self.kept_out
        )


@dataclass
class Provider:
    session: AsyncSession
    client_service: OAuthClientService[Any]
    token_service: OAuthTokenService[Any, Any, Any, Any]
    authorize: AuthorizationEndpoint[Any, Any, Any]
    token: TokenEndpoint[Any, Any, Any, Any]
    id_token_generator: IDTokenGenerator
    key_manager: InMemoryKeyManager
    status: HostStatus
    secrets: dict[str, str] = field(default_factory=dict)


@pytest.fixture
async def provider(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[Provider]:
    async with session_factory() as session:
        clients = OAuthClientRepository(session=session)
        client_service = OAuthClientService(
            clients,
            PasswordHash.recommended(),
            grant_repository=OAuthGrantRepository(session=session),
            authorization_code_repository=OAuthAuthorizationCodeRepository(
                session=session
            ),
            access_token_repository=OAuthAccessTokenRepository(session=session),
            refresh_token_repository=OAuthRefreshTokenRepository(session=session),
        )
        key_manager = InMemoryKeyManager()
        status = HostStatus()
        id_token_generator = IDTokenGenerator(key_manager, ISSUER)
        token_service = OAuthTokenService(
            client_repository=clients,
            authorization_code_repository=OAuthAuthorizationCodeRepository(
                session=session
            ),
            access_token_repository=OAuthAccessTokenRepository(session=session),
            refresh_token_repository=OAuthRefreshTokenRepository(session=session),
            token_hash_key=HASH_KEY,
            subject_status=status,
        )
        yield Provider(
            session=session,
            client_service=client_service,
            token_service=token_service,
            authorize=AuthorizationEndpoint(
                client_service=client_service,
                grant_repository=OAuthGrantRepository(session=session),
                authorization_code_repository=OAuthAuthorizationCodeRepository(
                    session=session
                ),
                code_hash_key=HASH_KEY,
            ),
            token=TokenEndpoint(
                token_service,
                client_service=client_service,
                id_token_generator=id_token_generator,
                claims_provider=HostClaims(),
            ),
            id_token_generator=id_token_generator,
            key_manager=key_manager,
            status=status,
        )


async def _client_id(provider: Provider, *, require_pkce: bool = True) -> str:
    client, credentials = await provider.client_service.create_client(
        "app",
        [REDIRECT_URI],
        allowed_scopes=["openid", "profile", "email"],
        allowed_grant_types=["authorization_code", "refresh_token"],
        require_pkce=require_pkce,
    )
    assert credentials.client_secret is not None
    provider.secrets[client.client_id] = credentials.client_secret
    return client.client_id


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


async def _consent(
    provider: Provider, params: dict[str, str], subject: Any
) -> AuthorizationResponse:
    """Ask for authorization, approving the consent form if one is needed."""
    response = await provider.authorize.handle_authorization_request(params, subject)
    if not response.requires_consent:
        return response
    assert response.consent_data is not None
    return await provider.authorize.handle_consent(
        {
            **params,
            "approved": "true",
            "consent_token": response.consent_data.consent_token,
        },
        subject,
    )


async def _authorize(
    provider: Provider,
    client_id: str,
    subject: Any,
    *,
    scope: str = "openid email",
    **extra: str,
) -> tuple[str, str]:
    """Run authorize + consent; return (code, code_verifier)."""
    verifier, challenge = _pkce()
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "scope": scope,
        "state": "st",
        "code_challenge": challenge,
        **extra,
    }
    response = await _consent(provider, params, subject)
    assert response.code is not None, response.error_description
    return response.code, verifier


async def _id_token_claims(provider: Provider, token: str, aud: str) -> dict:
    key = await provider.key_manager.get_active_signing_key()
    public = jwt.PyJWK(key.public_jwk.to_dict()).key
    return jwt.decode(token, public, ["RS256"], audience=aud, issuer=ISSUER)


async def _exchange(provider: Provider, client_id: str, code: str, verifier: str):
    return await provider.token({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "client_secret": provider.secrets[client_id],
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    })


@pytest.mark.anyio
async def test_code_from_authorization_endpoint_is_redeemable(
    provider: Provider,
) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, HostUser(id="42"))
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["sub"] == "42"
    assert "nonce" not in claims


# -- N4: nonce ---------------------------------------------------------------


@pytest.mark.anyio
async def test_nonce_reaches_id_token_through_consent(provider: Provider) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(
        provider, client_id, HostUser(id="42"), nonce="n-0S6_WzA2Mj"
    )
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["nonce"] == "n-0S6_WzA2Mj"


@pytest.mark.anyio
async def test_nonce_reaches_id_token_with_existing_grant(provider: Provider) -> None:
    client_id = await _client_id(provider)
    user = HostUser(id="42")
    await _authorize(provider, client_id, user, nonce="first")
    # Second authorization: the grant exists, so the code is issued at once.
    code, verifier = await _authorize(provider, client_id, user, nonce="second")
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["nonce"] == "second"


@pytest.mark.anyio
async def test_consent_data_carries_nonce(provider: Provider) -> None:
    client_id = await _client_id(provider)
    _, challenge = _pkce()
    response = await provider.authorize.handle_authorization_request(
        {
            "response_type": "code",
            "client_id": client_id,
            "scope": "openid",
            "code_challenge": challenge,
            "nonce": "abc",
        },
        None,
    )
    assert response.requires_login
    assert response.consent_data is not None
    assert response.consent_data.nonce == "abc"


# -- N5: host-supplied subject, claims provider, router ----------------------


@pytest.mark.anyio
async def test_authorize_with_host_subject_id(provider: Provider) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, "42", nonce="n")
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["sub"] == "42"
    # The grant was recorded for the string id: no consent the second time.
    params = {
        "response_type": "code",
        "client_id": client_id,
        "scope": "openid",
        "code_challenge": _pkce()[1],
    }
    again = await provider.authorize.handle_authorization_request(params, "42")
    assert again.code is not None


@pytest.mark.anyio
async def test_claims_follow_scopes_extras_always_present(provider: Provider) -> None:
    client_id = await _client_id(provider)
    userinfo = UserInfoEndpoint(provider.token_service, HostClaims())

    # scope "openid": no email, but the provider's custom claim.
    code, verifier = await _authorize(provider, client_id, "7", scope="openid")
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["groups"] == [f"{client_id}:admin"]
    assert "email" not in claims
    info = await userinfo(f"Bearer {response.access_token}")
    assert info == {"sub": "7", "groups": [f"{client_id}:admin"]}

    # scope "openid email": email too.
    code, verifier = await _authorize(provider, client_id, "7", scope="openid email")
    response = await _exchange(provider, client_id, code, verifier)
    assert response.id_token is not None
    claims = await _id_token_claims(provider, response.id_token, client_id)
    assert claims["email"] == "user7@example.com"
    assert claims["groups"] == [f"{client_id}:admin"]


@pytest.mark.anyio
async def test_router_without_session_middleware(provider: Provider) -> None:
    client_id = await _client_id(provider)
    signed_in: dict[str, str | None] = {"sub": None}

    def login_redirect(request: Request, params: dict[str, Any]) -> Response:
        return Redirect(f"/auth/login?next={quote(str(request.url))}")

    router = create_oauth_router(
        provider.client_service,
        provider.token_service,
        provider.authorize,
        transaction=nullcontext,
        get_current_subject=lambda _request: signed_in["sub"],
        login_redirect=login_redirect,
        id_token_generator=provider.id_token_generator,
        claims_provider=HostClaims(),
    )
    verifier, challenge = _pkce()
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "st",
        "code_challenge": challenge,
        "nonce": "router-nonce",
    }
    # On the test's event loop: an asyncpg connection serves only the loop
    # that opened it, and AsyncTestClient runs the app on another.
    app = Litestar(route_handlers=[router])
    # Litestar types the ASGI scope as TypedDicts, httpx as a mapping.
    transport = httpx.ASGITransport(app=cast("ASGIApp", app))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/oauth/authorize", params=params, follow_redirects=False)
        assert r.status_code == 302, r.text
        assert r.headers["location"].startswith("/auth/login?next=")

        signed_in["sub"] = "42"
        r = await client.get("/oauth/authorize", params=params, follow_redirects=False)
        assert r.json()["error"] == "consent_required"
        token = r.json()["consent_data"]["consent_token"]
        r = await client.post(
            "/oauth/authorize",
            data={**params, "approved": "true", "consent_token": token},
            follow_redirects=False,
        )
        assert r.status_code in {302, 303}, r.text
        query = parse_qs(urlsplit(r.headers["location"]).query)
        assert query["state"] == ["st"]

        r = await client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": query["code"][0],
                "client_id": client_id,
                "client_secret": provider.secrets[client_id],
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )
        assert r.status_code == 200, r.text
        claims = await _id_token_claims(provider, r.json()["id_token"], client_id)
        assert claims["nonce"] == "router-nonce"
        assert claims["groups"] == [f"{client_id}:admin"]


# -- N6: delete_client --------------------------------------------------------


async def _rows(provider: Provider, client_id: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for model in (
        OAuthGrant,
        OAuthAuthorizationCode,
        OAuthAccessToken,
        OAuthRefreshToken,
        OAuthClient,
    ):
        result = await provider.session.execute(
            select(func.count()).where(model.client_id == client_id)
        )
        counts[model.__name__] = result.scalar_one()
    return counts


@pytest.mark.anyio
async def test_delete_client_removes_grants_codes_and_tokens(
    provider: Provider,
) -> None:
    doomed = await _client_id(provider)
    kept = await _client_id(provider)
    for client_id in (doomed, kept):
        code, verifier = await _authorize(provider, client_id, "42")
        await _exchange(provider, client_id, code, verifier)
        await _authorize(provider, client_id, "42")  # an unredeemed code
    assert all((await _rows(provider, doomed)).values())

    await provider.client_service.delete_client(doomed)

    assert not any((await _rows(provider, doomed)).values())
    assert all((await _rows(provider, kept)).values())
    with pytest.raises(ClientNotFoundError):
        await provider.client_service.get_client(doomed)


async def _subject_rows(provider: Provider, client_id: str, subject: str) -> list[int]:
    counts = []
    for model in (
        OAuthGrant,
        OAuthAuthorizationCode,
        OAuthAccessToken,
        OAuthRefreshToken,
    ):
        result = await provider.session.execute(
            select(func.count()).where(
                model.client_id == client_id, model.subject_id == subject
            )
        )
        counts.append(result.scalar_one())
    return counts


@pytest.mark.anyio
async def test_a_revoked_grant_asks_for_consent_again(provider: Provider) -> None:
    client_id = await _client_id(provider)
    for subject in ("42", "43"):
        code, verifier = await _authorize(provider, client_id, subject)
        await _exchange(provider, client_id, code, verifier)
        await _authorize(provider, client_id, subject)  # an unredeemed code

    await provider.client_service.revoke_grant(client_id, "42")

    assert await _subject_rows(provider, client_id, "42") == [0, 0, 0, 0]
    assert all(await _subject_rows(provider, client_id, "43"))
    response = await provider.authorize.handle_authorization_request(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "code_challenge": _pkce()[1],
        },
        "42",
    )
    assert response.requires_consent


@pytest.mark.anyio
async def test_delete_unknown_client_raises(provider: Provider) -> None:
    with pytest.raises(ClientNotFoundError):
        await provider.client_service.delete_client("nope")


@pytest.mark.anyio
async def test_delete_client_needs_related_repositories(provider: Provider) -> None:
    client_id = await _client_id(provider)
    bare = OAuthClientService(
        provider.client_service.client_repository, PasswordHash.recommended()
    )
    with pytest.raises(TypeError, match="grant_repository"):
        await bare.delete_client(client_id)
    await provider.client_service.get_client(client_id)  # untouched


# -- N8: disabled subjects ----------------------------------------------------


async def _refresh(provider: Provider, client_id: str, refresh_token: str):
    return await provider.token({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": provider.secrets[client_id],
    })


@pytest.mark.anyio
async def test_refresh_refused_for_disabled_subject(provider: Provider) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, "42")
    tokens = await _exchange(provider, client_id, code, verifier)
    assert tokens.refresh_token is not None

    provider.status.disabled.add("42")
    with pytest.raises(TokenInvalidGrantError, match="no longer active"):
        await _refresh(provider, client_id, tokens.refresh_token)

    # Re-enabled: the same refresh token works again.
    provider.status.disabled.clear()
    refreshed = await _refresh(provider, client_id, tokens.refresh_token)
    assert refreshed.access_token


@pytest.mark.anyio
async def test_code_exchange_refused_for_disabled_subject(provider: Provider) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, "42")
    provider.status.disabled.add("42")
    with pytest.raises(TokenInvalidGrantError, match="no longer active"):
        await _exchange(provider, client_id, code, verifier)


@pytest.mark.anyio
async def test_a_subject_kept_out_of_one_client_keeps_the_others(
    provider: Provider,
) -> None:
    kept_out = await _client_id(provider)
    other = await _client_id(provider)
    refresh_tokens: dict[str, str] = {}
    for client_id in (kept_out, other):
        code, verifier = await _authorize(provider, client_id, "42")
        issued = await _exchange(provider, client_id, code, verifier)
        assert issued.refresh_token is not None
        refresh_tokens[client_id] = issued.refresh_token

    provider.status.kept_out.add(("42", kept_out))
    with pytest.raises(TokenInvalidGrantError, match="no longer active"):
        await _refresh(provider, kept_out, refresh_tokens[kept_out])
    refreshed = await _refresh(provider, other, refresh_tokens[other])
    assert refreshed.access_token


# -- PKCE, and the clients exempt from it ---------------------------------------


async def _authorize_without_pkce(provider: Provider, client_id: str):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "st",
    }
    return await _consent(provider, params, "42")


async def _exchange_without_verifier(provider: Provider, client_id: str, code: str):
    return await provider.token({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "client_secret": provider.secrets[client_id],
        "redirect_uri": REDIRECT_URI,
    })


@pytest.mark.anyio
async def test_a_client_requiring_pkce_gets_no_code_without_it(
    provider: Provider,
) -> None:
    client_id = await _client_id(provider)

    response = await _authorize_without_pkce(provider, client_id)

    assert response.code is None
    assert response.error == "invalid_request"
    assert "code_challenge" in (response.error_description or "")


@pytest.mark.anyio
async def test_an_exempt_confidential_client_signs_in_without_pkce(
    provider: Provider,
) -> None:
    client_id = await _client_id(provider, require_pkce=False)

    response = await _authorize_without_pkce(provider, client_id)
    assert response.code is not None
    tokens = await _exchange_without_verifier(provider, client_id, response.code)
    assert tokens.access_token

    # A verifier for a code issued without a challenge is refused: no mixing.
    again = await _authorize_without_pkce(provider, client_id)
    assert again.code is not None
    with pytest.raises(TokenInvalidGrantError):
        await _exchange(provider, client_id, again.code, _pkce()[0])


@pytest.mark.anyio
async def test_a_code_issued_with_a_challenge_needs_its_verifier(
    provider: Provider,
) -> None:
    client_id = await _client_id(provider, require_pkce=False)
    code, _verifier = await _authorize(provider, client_id, "42")

    with pytest.raises(TokenInvalidGrantError):
        await _exchange_without_verifier(provider, client_id, code)


@pytest.mark.anyio
async def test_only_a_confidential_client_can_be_exempt(provider: Provider) -> None:
    with pytest.raises(ValueError, match="confidential"):
        await provider.client_service.create_client(
            "spa", [REDIRECT_URI], client_type="public", require_pkce=False
        )


# -- Client authentication with HTTP Basic ------------------------------------


@pytest.mark.anyio
async def test_code_exchange_with_basic_auth_and_no_client_id_in_body(
    provider: Provider,
) -> None:
    """RFC 6749 §2.3.1: a confidential client may send its id only in Basic."""
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, HostUser(id="42"))

    response = await provider.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
        client_id=client_id,
        client_secret=provider.secrets[client_id],
    )

    assert response.access_token


@pytest.mark.anyio
async def test_code_exchange_without_any_client_id_is_refused(
    provider: Provider,
) -> None:
    client_id = await _client_id(provider)
    code, verifier = await _authorize(provider, client_id, HostUser(id="42"))

    with pytest.raises(TokenInvalidClientError, match="Missing client_id"):
        await provider.token({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        })


# -- Consent records its grant, or fails loudly -------------------------------


class _FailingCreate(RepositoryWrapper[Any]):
    """A grant repository whose writes fail, as a full disk or a lock would."""

    async def create(self, **data: Any) -> Any:
        msg = "disk full"
        raise RuntimeError(msg)


@pytest.mark.anyio
async def test_consent_does_not_swallow_a_failed_grant(provider: Provider) -> None:
    client_id = await _client_id(provider)
    provider.authorize.grant_repository = _FailingCreate(
        provider.authorize.grant_repository
    )

    with pytest.raises(RuntimeError, match="disk full"):
        await _authorize(provider, client_id, HostUser(id="42"))


@pytest.mark.anyio
async def test_consent_again_refreshes_the_grant_scope(provider: Provider) -> None:
    client_id = await _client_id(provider)
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": _pkce()[1],
    }
    await _consent(provider, {**params, "scope": "openid"}, "42")
    grant = await provider.authorize.grant_repository.get_one_by(
        client_id=client_id, subject_id="42"
    )
    first_granted_at = grant.granted_at

    await _consent(provider, {**params, "scope": "openid email"}, "42")

    grant = await provider.authorize.grant_repository.get_one_by(
        client_id=client_id, subject_id="42"
    )
    assert set(grant.scope.split()) == {"openid", "email"}
    assert grant.granted_at >= first_granted_at


def test_grant_timestamp_default_is_evaluated_per_row() -> None:
    column = OAuthGrant.__table__.c.granted_at
    assert column.default is not None
    assert column.default.is_callable
