"""Sessions end when the credentials or the account they stand for change.

A password change keeps the current session and ends the others, in each
adapter; deactivating a subject in the admin console ends all of them.
Against SQLite files, so Flask's per-thread event loops can share them.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from functools import partial

import anyio
import pytest
from flask import Flask
from litestar import Litestar, Request, get, post
from litestar.params import FromQuery
from litestar.testing import AsyncTestClient
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.pool import NullPool
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

import neozen.storage.sqlalchemy.schema  # ruff: ignore[unused-import]  side-effect: registers every table
from neozen.admin.services import AdminService
from neozen.core.session import password_stamp
from neozen.core.sync import run_sync
from neozen.ext import (
    flask as nz_flask,
    litestar as nz_litestar,
    starlette as nz_starlette,
)
from neozen.storage.sqlalchemy import SessionServiceFactory, create_subject_loader
from neozen.storage.sqlalchemy.base import Base, create_engine
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.repositories import SubjectRepository
from neozen.web.auth.backend import AuthBackendBase

SUBJECT_ID = "subject-1"


@pytest.fixture
def db(db_url: str) -> Iterator[async_sessionmaker[AsyncSession]]:
    """A synchronous fixture, so the Flask test can run outside an event loop.

    `NullPool` keeps no connection between calls, so each test's own event
    loop (or Flask's) opens its own.
    """
    engine = create_engine(db_url, poolclass=NullPool)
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


@dataclass(frozen=True)
class _User(nz_flask.UserMixin):
    id: str


async def _load(subject_id: str) -> _User:  # noqa: RUF029
    return _User(subject_id)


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
            revoked = await nz_litestar.logout_other_sessions(
                request, _User(SUBJECT_ID)
            )
            return {"revoked": revoked}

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
            revoked = await nz_starlette.logout_other_sessions(
                request, _User(SUBJECT_ID)
            )
            return JSONResponse({"revoked": revoked})

        async def me(request: StarletteRequest) -> JSONResponse:
            user = await nz_starlette.get_current_user(request)
            return JSONResponse({"signed_in": user is not None})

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
        neozen.subject_loader(create_subject_loader(db))  # as the guide does

        @app.post("/password")
        @nz_flask.login_required
        def password() -> dict[str, int]:
            return {"revoked": nz_flask.logout_other_sessions(_User(SUBJECT_ID))}

        @app.get("/me")
        def me() -> dict[str, bool]:
            return {"signed_in": nz_flask.is_authenticated()}

        client = app.test_client()
        client.set_cookie("neozen_session", mine)
        assert client.post("/password").json == {"revoked": 1}
        assert client.get("/me").json == {"signed_in": True}
        client.set_cookie("neozen_session", other)
        assert client.get("/me").json == {"signed_in": False}


class TestPasswordStamp:
    """A sign-in that checked a password changed since then opens a session
    that lets nobody in, though it came after the change ended the others."""

    @pytest.mark.anyio
    async def test_litestar(self, db: async_sessionmaker[AsyncSession]) -> None:
        await _set_password(db, "new-hash")
        sessions = SessionServiceFactory(db, "secret")

        @post("/login")
        async def login(request: Request, checked: FromQuery[str]) -> dict[str, str]:
            subject = Subject(
                id=SUBJECT_ID, email="alice@example.com", hashed_password=checked
            )
            return {"token": await nz_litestar.login_user(request, None, subject)}

        @post("/password", guards=[nz_litestar.login_required(redirect=False)])
        async def password(request: Request) -> dict[str, int]:
            await _set_password(db, "newer-hash")
            revoked = await nz_litestar.logout_other_sessions(request, _newer())
            return {"revoked": revoked}

        @get("/me", guards=[nz_litestar.login_required(redirect=False)])
        async def me() -> None:
            return None

        config = nz_litestar.NeoZenConfig(
            session_service=sessions, subject_loader=create_subject_loader(db)
        )
        app = Litestar(
            route_handlers=[login, password, me],
            plugins=[nz_litestar.NeoZenPlugin(config)],
        )
        async with AsyncTestClient(app=app) as client:

            async def sign_in(checked: str) -> dict[str, str]:
                response = await client.post("/login", params={"checked": checked})
                return {"Authorization": f"Bearer {response.json()['token']}"}

            stale, fresh = await sign_in("old-hash"), await sign_in("new-hash")
            assert (await client.get("/me", headers=stale)).status_code == 401
            assert (await client.get("/me", headers=fresh)).status_code == 200
            # Its own password change keeps the session that made it.
            assert (await client.post("/password", headers=fresh)).status_code == 201
            assert (await client.get("/me", headers=fresh)).status_code == 200

    @pytest.mark.anyio
    async def test_starlette(self, db: async_sessionmaker[AsyncSession]) -> None:
        await _set_password(db, "new-hash")
        sessions = SessionServiceFactory(db, "secret")
        stale = await sessions.create_session(
            SUBJECT_ID, password_stamp=password_stamp("old-hash")
        )
        fresh = await sessions.create_session(
            SUBJECT_ID, password_stamp=password_stamp("new-hash")
        )

        async def password(request: StarletteRequest) -> JSONResponse:
            await _set_password(db, "newer-hash")
            revoked = await nz_starlette.logout_other_sessions(request, _newer())
            return JSONResponse({"revoked": revoked})

        async def me(request: StarletteRequest) -> JSONResponse:
            user = await nz_starlette.get_current_user(request)
            return JSONResponse({"signed_in": user is not None})

        backend = nz_starlette.NeoZenBackend(
            session_service=sessions,
            subject_loader=create_subject_loader(db),
            cookie_secure=False,
        )
        app = Starlette(
            routes=[Route("/password", password, methods=["POST"]), Route("/me", me)],
            middleware=[Middleware(nz_starlette.NeoZenMiddleware, backend=backend)],
        )
        with TestClient(app) as client:
            client.cookies.set("neozen_session", stale)
            assert client.get("/me").json() == {"signed_in": False}
            client.cookies.set("neozen_session", fresh)
            assert client.get("/me").json() == {"signed_in": True}
            client.post("/password")
            assert client.get("/me").json() == {"signed_in": True}

    def test_flask(self, db: async_sessionmaker[AsyncSession]) -> None:
        anyio.run(_set_password, db, "new-hash")
        sessions = SessionServiceFactory(db, "secret")
        stale = anyio.run(
            partial(
                sessions.create_session,
                SUBJECT_ID,
                password_stamp=password_stamp("old-hash"),
            )
        )
        fresh = anyio.run(
            partial(
                sessions.create_session,
                SUBJECT_ID,
                password_stamp=password_stamp("new-hash"),
            )
        )

        app = Flask(__name__)
        app.secret_key = "test-secret"
        neozen = nz_flask.NeoZen(app, session_service=sessions, cookie_secure=False)
        neozen.subject_loader(create_subject_loader(db))

        @app.post("/password")
        @nz_flask.login_required
        def password() -> dict[str, int]:
            run_sync(_set_password(db, "newer-hash"))
            return {"revoked": nz_flask.logout_other_sessions(_newer())}

        @app.get("/me")
        def me() -> dict[str, bool]:
            return {"signed_in": nz_flask.is_authenticated()}

        client = app.test_client()
        client.set_cookie("neozen_session", stale)
        assert client.get("/me").json == {"signed_in": False}
        client.set_cookie("neozen_session", fresh)
        assert client.get("/me").json == {"signed_in": True}
        client.post("/password")
        assert client.get("/me").json == {"signed_in": True}


def _newer() -> Subject:
    """The subject as the password change left it."""
    return Subject(
        id=SUBJECT_ID, email="alice@example.com", hashed_password="newer-hash"
    )


async def _set_password(db: async_sessionmaker[AsyncSession], hashed: str) -> None:
    async with db() as session:
        await session.execute(
            update(Subject)
            .where(Subject.id == SUBJECT_ID)
            .values(hashed_password=hashed)
        )
        await session.commit()


async def _deactivate(admin: AdminService) -> None:
    await admin.deactivate_subject(SUBJECT_ID)


async def _update_inactive(admin: AdminService) -> None:
    """The way a CSV import deactivates."""
    await admin.update_subject(SUBJECT_ID, is_active=False)


class TestKeepSession:
    """`logout_other_sessions` stamps the session with the subject it is
    given, never with the hash stored when it runs."""

    @staticmethod
    async def _signed_in(
        db: async_sessionmaker[AsyncSession], hashed: str
    ) -> tuple[AuthBackendBase, SessionServiceFactory, str]:
        await _set_password(db, hashed)
        sessions = SessionServiceFactory(db, "secret")
        backend = AuthBackendBase(
            session_service=sessions, subject_loader=create_subject_loader(db)
        )
        token = await sessions.create_session(
            SUBJECT_ID, password_stamp=password_stamp(hashed)
        )
        return backend, sessions, token

    @staticmethod
    async def _usable(
        backend: AuthBackendBase, sessions: SessionServiceFactory, token: str
    ) -> bool:
        session = await sessions.validate_session(token)
        return (
            session is not None and await backend.session_subject(session) is not None
        )

    @pytest.mark.anyio
    async def test_a_stolen_session_doesnt_take_the_new_password(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        """Its request read the subject before the owner's change committed."""
        backend, sessions, stolen = await self._signed_in(db, "old-hash")
        session = await sessions.validate_session(stolen)
        assert session is not None
        subject = await backend.session_subject(session)  # the request's guard
        assert subject is not None

        await _set_password(db, "new-hash")  # the owner's change
        await backend.keep_session(session, subject)

        assert not await self._usable(backend, sessions, stolen)

    @pytest.mark.anyio
    async def test_the_changer_keeps_its_session_before_committing(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        """The new hash is not stored yet when the session is stamped."""
        backend, sessions, mine = await self._signed_in(db, "old-hash")
        session = await sessions.validate_session(mine)
        assert session is not None

        changed = Subject(
            id=SUBJECT_ID, email="alice@example.com", hashed_password="new-hash"
        )
        await backend.keep_session(session, changed)
        await _set_password(db, "new-hash")  # the request commits

        assert await self._usable(backend, sessions, mine)

    @pytest.mark.anyio
    async def test_another_subject_is_refused(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        backend, sessions, mine = await self._signed_in(db, "old-hash")
        session = await sessions.validate_session(mine)
        assert session is not None
        with pytest.raises(ValueError, match="own subject"):
            await backend.keep_session(session, _User("someone-else"))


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

    @pytest.mark.anyio
    async def test_reactivation_brings_no_session_back(
        self, db: async_sessionmaker[AsyncSession]
    ) -> None:
        """A sign-in that checked the account before its deactivation can add
        its session after the deactivation ended the others."""
        sessions = SessionServiceFactory(db, "secret")
        async with db() as session:
            await AdminService(session).deactivate_subject(SUBJECT_ID)
            await session.commit()
        token = await sessions.create_session(SUBJECT_ID)

        async with db() as session:
            await AdminService(session).activate_subject(SUBJECT_ID)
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
