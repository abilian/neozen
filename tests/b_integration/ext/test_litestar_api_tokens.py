"""Personal API tokens on Litestar: they open the routes that take them only."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from litestar import Litestar, Request, get, post
from litestar.testing import AsyncTestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.api_tokens import hash_api_token
from neozen.core.organizations import APPLICATION
from neozen.ext.litestar import (
    NeoZenConfig,
    NeoZenPlugin,
    api_token_required,
    api_token_subject,
    fresh_login_required,
    get_current_user,
    login_required,
    login_user,
    permissions_required,
    roles_required,
)
from neozen.storage.sqlalchemy import (
    ApiTokenServiceFactory,
    SessionServiceFactory,
    api_token_service,
    create_subject_loader,
)
from neozen.storage.sqlalchemy.models import ApiToken, Subject

pytestmark = pytest.mark.anyio

PREFIX = "nzt_"


@get("/api/reports", guards=[api_token_required("reports:read")])
async def reports(request: Request[Any, Any, Any]) -> dict[str, str]:
    return {"subject": api_token_subject(request).id}


@get("/api/mine", guards=[api_token_required(sessions=True)])
async def mine(request: Request[Any, Any, Any]) -> dict[str, str]:
    return {"subject": api_token_subject(request).id}


@get("/me", guards=[login_required(redirect=False)])
async def me(request: Request[Any, Any, Any]) -> dict[str, str | None]:
    user = await get_current_user(request)
    return {"subject": user.id if user else None}


@get("/roles", guards=[roles_required("user", redirect=False)])
async def roles() -> None:
    return None


@get("/permissions", guards=[permissions_required("x:y", redirect=False)])
async def permissions() -> None:
    return None


@get("/fresh", guards=[fresh_login_required(redirect=False)])
async def fresh() -> None:
    return None


@post("/login")
async def login(request: Request[Any, Any, Any]) -> dict[str, str]:
    subject = await request.app.state.loader("ann")
    return {"token": await login_user(request, None, subject)}


@pytest.fixture
async def factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> async_sessionmaker[AsyncSession]:
    async with session_factory() as db:
        db.add(Subject(id="ann", email="ann@example.com"))
        db.add(Subject(id="gone", email="gone@example.com", is_active=False))
        await db.commit()
    return session_factory


@pytest.fixture
async def client(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncTestClient[Litestar]]:
    loader = create_subject_loader(factory)
    config = NeoZenConfig(
        session_service=SessionServiceFactory(factory, "key"),
        subject_loader=loader,
        cookie_secure=False,
        api_tokens=ApiTokenServiceFactory(factory, prefix=PREFIX),
    )
    app = Litestar(
        [reports, mine, me, roles, permissions, fresh, login],
        plugins=[NeoZenPlugin(config)],
    )
    app.state.loader = loader
    async with AsyncTestClient(app=app) as client:
        yield client


async def _issue(
    factory: async_sessionmaker[AsyncSession],
    subject_id: str = "ann",
    *,
    scopes: tuple[str, ...] = ("reports:read",),
) -> str:
    async with factory() as db:
        _, secret = await api_token_service(db).issue(
            subject_id,
            "script",
            prefix=PREFIX,
            expires_at=None,
            actor_id=APPLICATION,
            scopes=scopes,
        )
        await db.commit()
    return secret


def _bearer(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


async def test_a_token_with_the_scopes_passes(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    secret = await _issue(factory)

    response = await client.get("/api/reports", headers=_bearer(secret))

    assert response.status_code == 200, response.text
    assert response.json() == {"subject": "ann"}
    async with factory() as db:
        [token] = (await db.execute(ApiToken.__table__.select())).all()
    assert token.last_used_at is not None  # committed by the middleware


async def test_a_token_without_them_gets_403(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    secret = await _issue(factory, scopes=("reports:write",))

    response = await client.get("/api/reports", headers=_bearer(secret))

    assert response.status_code == 403
    assert response.headers["www-authenticate"] == (
        'Bearer error="insufficient_scope", scope="reports:read"'
    )
    assert response.json()["error"] == "insufficient_scope"


@pytest.mark.parametrize(
    ("headers", "challenge"),
    [
        ({}, "Bearer"),
        (_bearer(PREFIX + "nope"), 'Bearer error="invalid_token"'),
        (_bearer("nope"), 'Bearer error="invalid_token"'),
    ],
    ids=["none", "unknown", "unknown, no prefix"],
)
async def test_without_a_valid_token_401(
    client: AsyncTestClient[Litestar], headers: dict[str, str], challenge: str
) -> None:
    response = await client.get("/api/reports", headers=headers)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == challenge


async def test_a_revoked_token_and_a_subject_not_loaded_get_401(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    revoked = await _issue(factory)
    async with factory() as db:
        await api_token_service(db).revoke_all("ann", actor_id=APPLICATION)
        await db.commit()
    inactive = await _issue(factory, "gone")

    for secret in (revoked, inactive):
        response = await client.get("/api/reports", headers=_bearer(secret))
        assert response.status_code == 401
        assert response.json()["error"] == "invalid_token"


@pytest.mark.parametrize("path", ["/me", "/roles", "/permissions", "/fresh"])
async def test_a_token_opens_nothing_else(
    client: AsyncTestClient[Litestar],
    factory: async_sessionmaker[AsyncSession],
    path: str,
) -> None:
    secret = await _issue(factory)

    response = await client.get(path, headers=_bearer(secret))

    assert response.status_code == 401


async def test_a_session_passes_only_where_sessions_are_let_in(
    client: AsyncTestClient[Litestar],
) -> None:
    session = (await client.post("/login")).json()["token"]

    assert (await client.get("/api/reports", headers=_bearer(session))).status_code == (
        401
    )
    response = await client.get("/api/mine", headers=_bearer(session))
    assert response.json() == {"subject": "ann"}
    assert (await client.get("/me", headers=_bearer(session))).status_code == 200


async def test_a_stale_cookie_hides_no_bearer(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    secret = await _issue(factory)
    session = (await client.post("/login")).json()["token"]
    client.cookies.set("neozen_session", "nz_session_stale")

    response = await client.get("/api/reports", headers=_bearer(secret))

    assert response.status_code == 200
    # A session's bearer too, as for a token without a prefix.
    assert (await client.get("/me", headers=_bearer(session))).status_code == 200


async def test_a_token_in_the_url_is_refused(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    secret = await _issue(factory)

    response = await client.get(
        "/api/reports", params={"access_token": secret}, headers=_bearer(secret)
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


@pytest.mark.parametrize(
    "secret",
    [secrets.token_urlsafe(32), "a24_" + secrets.token_urlsafe(32)],
    ids=["analytics, no prefix", "aipress24, its prefix"],
)
async def test_tokens_an_application_made_pass(
    client: AsyncTestClient[Litestar],
    factory: async_sessionmaker[AsyncSession],
    secret: str,
) -> None:
    async with factory() as db:
        db.add(
            ApiToken(
                id="moved",
                subject_id="ann",
                name="moved",
                token_hash=hash_api_token(secret),
                hint=secret[:10],
                scopes="reports:read",
                created_at=datetime.now(UTC) - timedelta(days=30),
            )
        )
        await db.commit()

    response = await client.get("/api/reports", headers=_bearer(secret))

    assert response.json() == {"subject": "ann"}


@pytest.mark.parametrize("prefix", ["nz_", "nz_session_x", ""])
async def test_a_prefix_a_session_could_have_stops_the_start(
    factory: async_sessionmaker[AsyncSession], prefix: str
) -> None:
    with pytest.raises(ValueError, match="prefix"):
        NeoZenConfig(
            session_service=SessionServiceFactory(factory, "key"),
            subject_loader=create_subject_loader(factory),
            api_tokens=ApiTokenServiceFactory(factory, prefix=prefix),
        )
