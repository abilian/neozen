"""Sessions end when the credentials or the account they stand for change.

A password change keeps the current session and ends the others, in each
adapter; deactivating a subject in the admin console ends all of them.
Against SQLite files, so Flask's per-thread event loops can share them.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import anyio
import pytest
from flask import Flask
from litestar import Litestar, Request, get, post
from litestar.testing import AsyncTestClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

import neozen.storage.sqlalchemy.schema  # ruff: ignore[unused-import]  side-effect: registers every table
from neozen.admin.services import AdminService
from neozen.ext import (
    flask as nz_flask,
    litestar as nz_litestar,
    starlette as nz_starlette,
)
from neozen.storage.sqlalchemy import SessionServiceFactory
from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.repositories import SubjectRepository

SUBJECT_ID = "subject-1"


@pytest.fixture
def db(tmp_path: Path) -> Iterator[async_sessionmaker[AsyncSession]]:
    """A synchronous fixture, so the Flask test can run outside an event loop.

    `NullPool` keeps no connection between calls, so each test's own event
    loop (or Flask's) opens its own.
    """
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'neozen.db'}", poolclass=NullPool
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def create() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with session_factory() as session:
            await SubjectRepository(session=session).add(
                Subject(id=SUBJECT_ID, email="Alice@Example.com")
            )
            await session.commit()

    anyio.run(create)
    yield session_factory
    anyio.run(engine.dispose)


async def _load(subject_id: str) -> dict[str, str]:  # noqa: RUF029
    return {"id": subject_id}


@dataclass(frozen=True)
class _FlaskUser(nz_flask.UserMixin):
    id: str


class TestLitestar:
    @pytest.mark.anyio
    async def test_password_change_ends_the_other_sessions(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        sessions = SessionServiceFactory(db, "secret")
        other = await sessions.create_session(SUBJECT_ID)

        @post("/login")
        async def login(request: Request) -> dict[str, str]:
            subject = Subject(id=SUBJECT_ID, email="alice@example.com")
            return {"token": await nz_litestar.login_user(request, None, subject)}

        @post("/password", guards=[nz_litestar.login_required(redirect=False)])
        async def password(request: Request) -> dict[str, int]:
            return {"revoked": await nz_litestar.logout_other_sessions(request)}

        @get("/me", guards=[nz_litestar.login_required(redirect=False)])
        async def me() -> None:
            return None

        config = nz_litestar.NeoZenConfig(
            session_service=sessions, subject_loader=_load
        )
        app = Litestar(
            route_handlers=[login, password, me],
            plugins=[nz_litestar.NeoZenPlugin(config)],
        )
        async with AsyncTestClient(app=app) as client:
            token = (await client.post("/login")).json()["token"]
            mine = {"Authorization": f"Bearer {token}"}
            response = await client.post("/password", headers=mine)
            assert response.json() == {"revoked": 1}
            assert (await client.get("/me", headers=mine)).status_code == 200
            theirs = {"Authorization": f"Bearer {other}"}
            assert (await client.get("/me", headers=theirs)).status_code == 401


class TestStarlette:
    @pytest.mark.anyio
    async def test_password_change_ends_the_other_sessions(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        sessions = SessionServiceFactory(db, "secret")
        mine = await sessions.create_session(SUBJECT_ID)
        other = await sessions.create_session(SUBJECT_ID)

        async def password(request: StarletteRequest) -> JSONResponse:
            revoked = await nz_starlette.logout_other_sessions(request)
            return JSONResponse({"revoked": revoked})

        async def me(request: StarletteRequest) -> JSONResponse:
            return JSONResponse({"signed_in": nz_starlette.is_authenticated(request)})

        backend = nz_starlette.NeoZenBackend(
            session_service=sessions, subject_loader=_load, cookie_secure=False
        )
        app = Starlette(
            routes=[Route("/password", password, methods=["POST"]), Route("/me", me)],
            middleware=[Middleware(nz_starlette.NeoZenMiddleware, backend=backend)],
        )
        with TestClient(app) as client:
            client.cookies.set("neozen_session", mine)
            assert client.post("/password").json() == {"revoked": 1}
            assert client.get("/me").json() == {"signed_in": True}
            client.cookies.set("neozen_session", other)
            assert client.get("/me").json() == {"signed_in": False}


class TestFlask:
    def test_password_change_ends_the_other_sessions(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        sessions = SessionServiceFactory(db, "secret")
        mine = anyio.run(sessions.create_session, SUBJECT_ID)
        other = anyio.run(sessions.create_session, SUBJECT_ID)

        app = Flask(__name__)
        app.secret_key = "test-secret"
        neozen = nz_flask.NeoZen(app, session_service=sessions, cookie_secure=False)
        neozen.subject_loader(_FlaskUser)

        @app.post("/password")
        @nz_flask.login_required
        def password() -> dict[str, int]:
            return {"revoked": nz_flask.logout_other_sessions()}

        @app.get("/me")
        def me() -> dict[str, bool]:
            return {"signed_in": nz_flask.is_authenticated()}

        client = app.test_client()
        client.set_cookie("neozen_session", mine)
        assert client.post("/password").json == {"revoked": 1}
        assert client.get("/me").json == {"signed_in": True}
        client.set_cookie("neozen_session", other)
        assert client.get("/me").json == {"signed_in": False}


async def _deactivate(admin: AdminService) -> None:
    await admin.deactivate_subject(SUBJECT_ID)


async def _update_inactive(admin: AdminService) -> None:
    """The way a CSV import deactivates."""
    await admin.update_subject(SUBJECT_ID, is_active=False)


class TestAdminConsole:
    @pytest.mark.anyio
    @pytest.mark.parametrize("deactivate", [_deactivate, _update_inactive])
    async def test_deactivation_ends_every_session(
        self,
        db: async_sessionmaker[AsyncSession],
        deactivate: Callable[[AdminService], Awaitable[None]],
    ) -> None:
        sessions = SessionServiceFactory(db, "secret")
        token = await sessions.create_session(SUBJECT_ID)

        async with db() as session:
            await deactivate(AdminService(session))
            await session.commit()

        assert await sessions.validate_session(token) is None


class TestEmailCase:
    @pytest.mark.anyio
    async def test_email_is_stored_and_found_in_lowercase(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        async with db() as session:
            subjects = SubjectRepository(session=session)
            found = await subjects.get_one_by(email="ALICE@example.COM")
            await session.refresh(found)
        assert (found.id, found.email) == (SUBJECT_ID, "alice@example.com")

    @pytest.mark.anyio
    async def test_emails_differing_by_case_collide(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        async with db() as session:
            session.add(Subject(id="subject-2", email="alice@EXAMPLE.com"))
            with pytest.raises(IntegrityError):
                await session.commit()
