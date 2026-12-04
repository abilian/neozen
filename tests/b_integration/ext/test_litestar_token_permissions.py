"""`permissions_required(..., tokens=True)`: a token does what its holder may,
within its scopes. A token bound to a place is checked where the handler
knows the place."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import pytest
from litestar import Litestar, Request, get, post
from litestar.params import FromPath
from litestar.testing import AsyncTestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.authz import AuthorizationService, Scope, resource
from neozen.core.organizations import APPLICATION
from neozen.ext.litestar import (
    NeoZenConfig,
    NeoZenPlugin,
    api_token_grant,
    api_token_required,
    api_token_subject,
    login_user,
    permissions_required,
)
from neozen.storage.sqlalchemy import (
    ApiTokenServiceFactory,
    RoleServiceFactory,
    SessionServiceFactory,
    api_token_service,
    create_subject_loader,
    role_service,
)
from neozen.storage.sqlalchemy.models import Subject

pytestmark = pytest.mark.anyio

PREFIX = "nzt_"
PROJECT_42 = resource("project", "42")


@post(
    "/api/issues",
    guards=[permissions_required("issue:write", tokens=True, redirect=False)],
)
async def open_issue(request: Request[Any, Any, Any]) -> dict[str, Any]:
    grant = api_token_grant(request)
    return {
        "subject": api_token_subject(request).id,
        "bound": None if grant is None or grant.bound is None else grant.bound.id,
    }


@post("/api/projects/{project_id:str}/issues", guards=[api_token_required()])
async def open_project_issue(
    request: Request[Any, Any, Any], project_id: FromPath[str]
) -> dict[str, bool]:
    async with request.app.state.factory() as db:
        allowed = await AuthorizationService(role_service(db)).has_permission(
            api_token_subject(request).id,
            "issue:write",
            scopes=[resource("project", project_id)],
            token=api_token_grant(request),
        )
    return {"allowed": allowed}


@get("/plain", guards=[permissions_required("issue:write", redirect=False)])
async def plain() -> None:
    return None


@post("/login")
async def login(request: Request[Any, Any, Any]) -> dict[str, str]:
    subject = await request.app.state.loader("ann")
    return {"token": await login_user(request, None, subject)}


@pytest.fixture
async def factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> async_sessionmaker[AsyncSession]:
    """ann writes issues everywhere, bob on the project 42, cy nowhere."""
    async with session_factory() as db:
        db.add_all([
            Subject(id=s, email=f"{s}@example.com") for s in ("ann", "bob", "cy")
        ])
        await db.flush()
        roles = role_service(db)
        await roles.create_role("writer", ["issue:write"])
        await roles.assign_role("ann", "writer")
        await roles.assign_role("bob", "writer", scope=PROJECT_42)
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
        role_service=RoleServiceFactory(factory),
    )
    app = Litestar(
        [open_issue, open_project_issue, plain, login],
        plugins=[NeoZenPlugin(config)],
    )
    app.state.loader = loader
    app.state.factory = factory
    async with AsyncTestClient(app=app) as client:
        yield client


async def _issue(
    factory: async_sessionmaker[AsyncSession],
    subject_id: str,
    *scopes: str,
    bound: Scope | None = None,
) -> dict[str, str]:
    async with factory() as db:
        _, secret = await api_token_service(db).issue(
            subject_id,
            "script",
            prefix=PREFIX,
            expires_at=None,
            actor_id=APPLICATION,
            scopes=scopes,
            bound=bound,
        )
        await db.commit()
    return {"Authorization": f"Bearer {secret}"}


async def test_a_token_does_what_its_holder_may_within_its_scopes(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    allowed = await client.post(
        "/api/issues", headers=await _issue(factory, "ann", "issue:*")
    )
    outside = await client.post(
        "/api/issues", headers=await _issue(factory, "ann", "reports:read")
    )
    holder_lacks = await client.post(
        "/api/issues", headers=await _issue(factory, "cy", "issue:write")
    )

    assert (allowed.status_code, allowed.json()) == (
        201,
        {"subject": "ann", "bound": None},
    )
    assert outside.status_code == 403
    assert 'error="insufficient_scope"' in outside.headers["www-authenticate"]
    assert holder_lacks.status_code == 403


async def test_a_bound_token_is_refused_by_a_route_without_a_place(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    """Even its holder's global roles: the route names no place."""
    for holder in ("ann", "bob"):
        bound = await _issue(factory, holder, "issue:write", bound=PROJECT_42)

        refused = await client.post("/api/issues", headers=bound)

        assert refused.status_code == 403
        assert "insufficient_scope" in refused.headers["www-authenticate"]


async def test_a_bound_token_uses_the_roles_held_there(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    bound = await _issue(factory, "bob", "issue:write", bound=PROJECT_42)
    elsewhere = await _issue(
        factory, "bob", "issue:write", bound=resource("project", "7")
    )

    async def allowed(project: str, headers: dict[str, str]) -> bool:
        reply = await client.post(f"/api/projects/{project}/issues", headers=headers)
        return reply.json()["allowed"]

    assert await allowed("42", bound)
    assert not await allowed("7", bound)
    assert not await allowed("7", elsewhere)


async def test_a_session_still_gets_in_and_a_bad_token_is_refused(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    bad = await client.post(
        "/api/issues", headers={"Authorization": f"Bearer {PREFIX}nope"}
    )
    session = (await client.post("/login")).json()["token"]
    signed_in = await client.post(
        "/api/issues", headers={"Authorization": f"Bearer {session}"}
    )

    assert bad.status_code == 401
    assert (signed_in.status_code, signed_in.json()) == (
        201,
        {"subject": "ann", "bound": None},
    )


async def test_a_route_without_tokens_ignores_them(
    client: AsyncTestClient[Litestar], factory: async_sessionmaker[AsyncSession]
) -> None:
    headers = await _issue(factory, "ann", "issue:write")

    assert (await client.get("/plain", headers=headers)).status_code == 401


@dataclass(frozen=True)
class AppUser:
    """An application's own user, whose id isn't NeoZen's subject id."""

    id: str
    is_active: bool = True


async def test_the_roles_are_the_token_holders_whatever_the_app_loads(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def load(subject_id: str) -> AppUser:
        return AppUser(id=f"user-{subject_id}")

    config = NeoZenConfig(
        session_service=SessionServiceFactory(factory, "key"),
        subject_loader=load,
        cookie_secure=False,
        api_tokens=ApiTokenServiceFactory(factory, prefix=PREFIX),
        role_service=RoleServiceFactory(factory),
    )
    app = Litestar([open_issue], plugins=[NeoZenPlugin(config)])
    headers = await _issue(factory, "ann", "issue:write")

    async with AsyncTestClient(app=app) as client:
        response = await client.post("/api/issues", headers=headers)

    assert response.json() == {"subject": "user-ann", "bound": None}
