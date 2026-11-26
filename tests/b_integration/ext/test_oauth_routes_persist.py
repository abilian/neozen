"""OAuth routes on real SQLAlchemy sessions, on every framework.

Each request gets its own session and transaction, so what a route does
is visible to the next request and to other workers.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx
import pytest
from flask import Flask, g
from flask_wtf import CSRFProtect
from litestar import Litestar
from pwdlib import PasswordHash
from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)
from starlette.applications import Starlette
from starlette.routing import Mount

from neozen.core.crypto import generate_token_hash_pair
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.exceptions import SubjectInactiveError
from neozen.core.oauth.services import OAuthTokenService
from neozen.core.oidc.claims import SubjectClaims
from neozen.core.oidc.id_token import IDTokenGenerator
from neozen.core.oidc.keys import InMemoryKeyManager
from neozen.ext.flask.oauth import create_oauth_blueprint
from neozen.ext.litestar.oauth import create_oauth_router
from neozen.ext.starlette.oauth import create_oauth_routes
from neozen.storage.sqlalchemy import (
    ActiveSubjects,
    Subject,
    request_sessions,
    request_transaction,
)
from neozen.storage.sqlalchemy.oauth_models import (
    OAuthAccessToken,
    OAuthClient,
    OAuthRefreshToken,
)
from neozen.storage.sqlalchemy.oauth_repositories import (
    OAuthAccessTokenRepository,
    OAuthAuthorizationCodeRepository,
    OAuthClientRepository,
    OAuthGrantRepository,
    OAuthRefreshTokenRepository,
)
from neozen.web.oauth import AuthorizationEndpoint

FRAMEWORKS = ["litestar", "starlette", "flask"]
HASH_KEY = "k" * 32
ISSUER = "https://auth.test"


@pytest.fixture
def engine(async_engine: AsyncEngine) -> AsyncEngine:
    return async_engine


class Claims:
    async def get_claims(
        self, subject_id: str, scopes: list[str], *, client_id: str
    ) -> SubjectClaims:
        return SubjectClaims(sub=subject_id)


def _app(
    framework: str,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    signed_in: str | None = None,
    session: Any = None,
) -> Any:
    """The OAuth routes on `framework`, `signed_in` the app's signed-in subject.

    `session` stands for NeoZen's session, where the adapters read when the
    subject signed in.
    """
    sessions = request_sessions(session_factory)
    client_service = OAuthClientService(
        OAuthClientRepository(session=sessions),
        PasswordHash.recommended(),
        grant_repository=OAuthGrantRepository(session=sessions),
        authorization_code_repository=OAuthAuthorizationCodeRepository(
            session=sessions
        ),
    )
    token_service = OAuthTokenService(
        OAuthClientRepository(session=sessions),
        OAuthAuthorizationCodeRepository(session=sessions),
        OAuthAccessTokenRepository(session=sessions),
        OAuthRefreshTokenRepository(session=sessions),
        token_hash_key=HASH_KEY,
        subject_status=None,
    )
    transaction = request_transaction(sessions)
    oidc: dict[str, Any] = {
        "id_token_generator": IDTokenGenerator(InMemoryKeyManager(), ISSUER),
        "claims_provider": Claims(),
        "authorization_endpoint": AuthorizationEndpoint(
            client_service=client_service,
            grant_repository=OAuthGrantRepository(session=sessions),
            authorization_code_repository=OAuthAuthorizationCodeRepository(
                session=sessions
            ),
            code_hash_key=HASH_KEY,
        ),
        "get_current_subject": _signed_in(framework, signed_in, session),
    }
    if framework == "litestar":
        router = create_oauth_router(
            client_service, token_service, transaction=transaction, **oidc
        )
        return Litestar(route_handlers=[router])
    if framework == "starlette":
        routes = create_oauth_routes(
            client_service, token_service, transaction=transaction, **oidc
        )
        return Starlette(routes=[Mount("/oauth", routes=routes)])
    app = Flask(__name__)
    app.register_blueprint(
        create_oauth_blueprint(
            client_service, token_service, transaction=transaction, **oidc
        ),
        url_prefix="/oauth",
    )
    return app


def _signed_in(framework: str, subject: str | None, session: Any) -> Any:
    """The app's getter, setting NeoZen's session as its middleware would."""
    if framework == "flask":  # Flask's getter takes no request

        def flask_getter() -> str | None:
            g._neozen_session = session
            return subject

        return flask_getter

    def getter(request: Any) -> str | None:
        request.state.neozen_session = session
        return subject

    return getter


async def _create_client(
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[str, str]:
    async with session_factory() as session:
        service = OAuthClientService(
            OAuthClientRepository(session=session), PasswordHash.recommended()
        )
        client, credentials = await service.create_client(
            "app",
            ["https://app.example/cb"],
            client_type="confidential",
            allowed_scopes=["read"],
            allowed_grant_types=["client_credentials", "refresh_token"],
            token_endpoint_auth_method="client_secret_basic",
        )
        await session.commit()
    assert credentials.client_secret is not None
    return client.client_id, credentials.client_secret


def _http(framework: str, app: Any) -> httpx.AsyncClient:
    if framework == "flask":
        transport: httpx.AsyncBaseTransport = _FlaskTransport(app)
    else:
        transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


class _FlaskTransport(httpx.AsyncBaseTransport):
    """Calls the WSGI app off the event loop, as a threaded server would."""

    def __init__(self, app: Flask) -> None:
        self.client = app.test_client()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()

        def call() -> Any:
            return self.client.open(
                request.url.path,
                query_string=request.url.query.decode(),
                method=request.method,
                headers=dict(request.headers),
                data=body,
            )

        response = await anyio.to_thread.run_sync(call)
        return httpx.Response(
            response.status_code,
            headers=dict(response.headers),
            content=response.data,
        )


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_issued_token_is_committed(framework: str, engine: AsyncEngine) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)

    async with _http(framework, _app(framework, factory)) as http:
        reply = await http.post(
            "/oauth/token",
            data={"grant_type": "client_credentials", "scope": "read"},
            auth=(client_id, secret),
        )
    assert reply.status_code == 200, reply.text

    async with factory() as session:
        tokens = (await session.scalars(select(OAuthAccessToken))).all()
    assert len(tokens) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_a_token_asked_without_a_scope_has_none(
    framework: str, engine: AsyncEngine
) -> None:
    """RFC 6749 §3.3 lets the scope out; storing it as NULL answered 500."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)

    async with _http(framework, _app(framework, factory)) as http:
        reply = await http.post(
            "/oauth/token",
            data={"grant_type": "client_credentials"},
            auth=(client_id, secret),
        )
    assert reply.status_code == 200, reply.text

    async with factory() as session:
        token = (await session.scalars(select(OAuthAccessToken))).one()
    assert token.scope == ""


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_a_repeated_parameter_is_refused(
    framework: str, engine: AsyncEngine
) -> None:
    """RFC 6749 §3.2; the frameworks kept the first value, or the last."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)

    async with _http(framework, _app(framework, factory)) as http:
        reply = await http.post(
            "/oauth/token",
            content="grant_type=client_credentials&scope=read&scope=write",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            auth=(client_id, secret),
        )

    assert reply.status_code == 400
    assert reply.json()["error"] == "invalid_request"


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_concurrent_requests_get_their_own_session(
    framework: str, engine: AsyncEngine
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)
    statuses: list[int] = []

    async with _http(framework, _app(framework, factory)) as http:

        async def ask() -> None:
            reply = await http.post(
                "/oauth/token",
                data={"grant_type": "client_credentials", "scope": "read"},
                auth=(client_id, secret),
            )
            statuses.append(reply.status_code)

        async with anyio.create_task_group() as group:
            for _ in range(8):
                group.start_soon(ask)

    assert statuses == [200] * 8
    async with factory() as session:
        tokens = (await session.scalars(select(OAuthAccessToken))).all()
    assert len(tokens) == 8


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_refused_replay_still_commits_the_revocation(
    framework: str, engine: AsyncEngine
) -> None:
    """A refresh token coming back has leaked: its successor dies too."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)
    first, first_hash = generate_token_hash_pair(HASH_KEY, prefix="nz_rt_")
    async with factory() as session:
        session.add(
            OAuthRefreshToken(
                token_hash=first_hash,
                client_id=client_id,
                subject_id="subject-1",
                scope="read",
                created_at=datetime.now(UTC),
            )
        )
        await session.commit()

    async with _http(framework, _app(framework, factory)) as http:

        async def refresh(token: str) -> httpx.Response:
            return await http.post(
                "/oauth/token",
                data={"grant_type": "refresh_token", "refresh_token": token},
                auth=(client_id, secret),
            )

        rotated = await refresh(first)
        assert rotated.status_code == 200, rotated.text
        second = rotated.json()["refresh_token"]

        replay = await refresh(first)
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"

        assert (await refresh(second)).status_code == 400

    async with factory() as session:
        stored = (await session.scalars(select(OAuthRefreshToken))).all()
    assert len(stored) == 2
    assert all(token.revoked_at is not None for token in stored)


@pytest.mark.anyio
async def test_a_deactivated_subject_loses_its_tokens(engine: AsyncEngine) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, _ = await _create_client(factory)
    now = datetime.now(UTC)
    access, access_hash = generate_token_hash_pair(HASH_KEY, prefix="nz_at_")
    refresh, refresh_hash = generate_token_hash_pair(HASH_KEY, prefix="nz_rt_")
    async with factory() as session:
        subject = Subject(id="s1", email="s1@example.com", is_active=True)
        session.add(subject)
        session.add(
            OAuthAccessToken(
                token_hash=access_hash,
                client_id=client_id,
                subject_id="s1",
                scope="read",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        session.add(
            OAuthRefreshToken(
                token_hash=refresh_hash,
                client_id=client_id,
                subject_id="s1",
                scope="read",
                created_at=now,
            )
        )
        await session.commit()

    async with factory() as session:
        service = OAuthTokenService(
            OAuthClientRepository(session=session),
            OAuthAuthorizationCodeRepository(session=session),
            OAuthAccessTokenRepository(session=session),
            OAuthRefreshTokenRepository(session=session),
            token_hash_key=HASH_KEY,
            subject_status=ActiveSubjects(factory),
        )
        introspected = await service.introspect_access_token(access)
        assert introspected is not None
        assert introspected["active"] is True

        async with factory() as other:
            stored = await other.get(Subject, "s1")
            assert stored is not None
            stored.is_active = False
            await other.commit()

        assert await service.introspect_access_token(access) == {"active": False}
        assert await service.introspect_refresh_token(refresh) == {"active": False}
        with pytest.raises(SubjectInactiveError):
            await service.validate_refresh_token(refresh, client_id)


@pytest.mark.anyio
async def test_a_deactivated_clients_tokens_introspect_as_inactive(
    engine: AsyncEngine,
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, _ = await _create_client(factory)
    now = datetime.now(UTC)
    access, access_hash = generate_token_hash_pair(HASH_KEY, prefix="nz_at_")
    async with factory() as session:
        session.add(
            OAuthAccessToken(
                token_hash=access_hash,
                client_id=client_id,
                subject_id=client_id,
                scope="read",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        await session.commit()

        service = OAuthTokenService(
            OAuthClientRepository(session=session),
            OAuthAuthorizationCodeRepository(session=session),
            OAuthAccessTokenRepository(session=session),
            OAuthRefreshTokenRepository(session=session),
            token_hash_key=HASH_KEY,
            subject_status=None,
        )
        introspected = await service.introspect_access_token(access)
        assert introspected is not None
        assert introspected["active"] is True

        client = await session.get(OAuthClient, client_id)
        assert client is not None
        client.is_active = False
        await session.flush()

        assert await service.introspect_access_token(access) == {"active": False}


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_openid_requests_get_an_id_token(
    framework: str, engine: AsyncEngine
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)
    first, first_hash = generate_token_hash_pair(HASH_KEY, prefix="nz_rt_")
    async with factory() as session:
        session.add(
            OAuthRefreshToken(
                token_hash=first_hash,
                client_id=client_id,
                subject_id="subject-1",
                scope="openid",
                created_at=datetime.now(UTC),
            )
        )
        await session.commit()

    async with _http(framework, _app(framework, factory)) as http:
        reply = await http.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": first},
            auth=(client_id, secret),
        )

    assert reply.status_code == 200, reply.text
    assert reply.json()["id_token"]


@pytest.mark.anyio
async def test_flask_token_endpoint_survives_csrf_protect(engine: AsyncEngine) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)
    sessions = request_sessions(factory)
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "s" * 32
    CSRFProtect(app)
    app.register_blueprint(
        create_oauth_blueprint(
            OAuthClientService(
                OAuthClientRepository(session=sessions), PasswordHash.recommended()
            ),
            OAuthTokenService(
                OAuthClientRepository(session=sessions),
                OAuthAuthorizationCodeRepository(session=sessions),
                OAuthAccessTokenRepository(session=sessions),
                OAuthRefreshTokenRepository(session=sessions),
                token_hash_key=HASH_KEY,
                subject_status=None,
            ),
            transaction=request_transaction(sessions),
        ),
        url_prefix="/oauth",
    )

    async with _http("flask", app) as http:
        reply = await http.post(
            "/oauth/token",
            data={"grant_type": "client_credentials", "scope": "read"},
            auth=(client_id, secret),
        )

    assert reply.status_code == 200, reply.text


async def _subject(session_factory: async_sessionmaker[AsyncSession]) -> None:
    async with session_factory() as session:
        session.add(Subject(id="alice", email="alice@example.com"))
        await session.commit()


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_the_authorization_code_flow(framework: str, engine: AsyncEngine) -> None:
    """/authorize, consent, then the code for tokens, on every adapter."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    await _subject(factory)
    async with factory() as session:
        client, credentials = await OAuthClientService(
            OAuthClientRepository(session=session), PasswordHash.recommended()
        ).create_client(
            "app",
            ["https://app.example/cb"],
            client_type="confidential",
            allowed_scopes=["openid"],
            allowed_grant_types=["authorization_code"],
            require_pkce=False,
        )
        await session.commit()
    request = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": "https://app.example/cb",
        "scope": "openid",
        "state": "xyz",
    }

    async with _http(framework, _app(framework, factory)) as http:
        to_login = await http.get("/oauth/authorize", params=request)
    async with _http(framework, _app(framework, factory, signed_in="alice")) as http:
        # No consent page in this app: the consent data comes as JSON.
        consent = (await http.get("/oauth/authorize", params=request)).json()
        approved = await http.post(
            "/oauth/authorize",
            data={
                **{k: v or "" for k, v in consent["consent_data"].items()},
                "approved": "true",
            },
        )
        assert approved.status_code in {302, 303}, (consent, approved.text)
        code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
        tokens = await http.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.example/cb",
            },
            auth=(client.client_id, credentials.client_secret or ""),
        )

    assert to_login.status_code in {302, 303}
    assert to_login.headers["location"].startswith("/login?next=")
    assert tokens.status_code == 200, tokens.text
    assert tokens.json()["id_token"]


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_an_authorization_request_may_be_posted(
    framework: str, engine: AsyncEngine
) -> None:
    """OIDC Core §3.1.2.1: GET and POST; only a consent form carries a token."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    await _subject(factory)
    async with factory() as session:
        client, _ = await OAuthClientService(
            OAuthClientRepository(session=session), PasswordHash.recommended()
        ).create_client(
            "app",
            ["https://app.example/cb"],
            allowed_scopes=["openid"],
            allowed_grant_types=["authorization_code"],
            require_pkce=False,
        )
        await session.commit()
    request = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": "https://app.example/cb",
        "scope": "openid",
    }

    async with _http(framework, _app(framework, factory)) as http:
        to_login = await http.post("/oauth/authorize", data=request)
    async with _http(framework, _app(framework, factory, signed_in="alice")) as http:
        consent = await http.post("/oauth/authorize", data=request)

    next_url = parse_qs(urlsplit(to_login.headers["location"]).query)["next"][0]
    assert parse_qs(urlsplit(next_url).query)["client_id"] == [client.client_id]
    assert consent.json()["consent_data"]["consent_token"]


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_max_age_reads_the_sign_in_time_from_neozens_session(
    framework: str, engine: AsyncEngine
) -> None:
    factory = async_sessionmaker(engine, expire_on_commit=False)
    await _subject(factory)
    async with factory() as session:
        client, _ = await OAuthClientService(
            OAuthClientRepository(session=session), PasswordHash.recommended()
        ).create_client(
            "app",
            ["https://app.example/cb"],
            allowed_scopes=["openid"],
            allowed_grant_types=["authorization_code"],
            require_pkce=False,
        )
        await session.commit()
    request = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": "https://app.example/cb",
        "scope": "openid",
        "max_age": "60",
    }

    replies = {}
    for name, minutes in (("recent", 0), ("old", 5)):
        neozen_session = SimpleNamespace(
            created_at=datetime.now(UTC) - timedelta(minutes=minutes)
        )
        app = _app(framework, factory, signed_in="alice", session=neozen_session)
        async with _http(framework, app) as http:
            replies[name] = await http.get("/oauth/authorize", params=request)

    assert replies["recent"].json()["consent_data"]["consent_token"]
    to_login = replies["old"].headers["location"]
    next_url = parse_qs(urlsplit(to_login).query)["next"][0]
    assert "login_after" in parse_qs(urlsplit(next_url).query)


@pytest.mark.anyio
@pytest.mark.parametrize("framework", FRAMEWORKS)
async def test_a_revocation_answers_an_empty_body(
    framework: str, engine: AsyncEngine
) -> None:
    """RFC 7009 §2.2: Litestar answered "null", the others nothing."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    client_id, secret = await _create_client(factory)

    async with _http(framework, _app(framework, factory)) as http:
        reply = await http.post(
            "/oauth/revoke", data={"token": "nz_at_unknown"}, auth=(client_id, secret)
        )

    assert (reply.status_code, reply.content) == (200, b"")
