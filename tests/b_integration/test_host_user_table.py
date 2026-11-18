"""A host application that keeps its own user table, signed in over an API.

Shaped like OspoBox: a ``users`` table with its own UUID ids, holding
only the host's columns (``account_id``, ``last_seen_at``) and a
``subject_id`` naming the NeoZen subject that holds the person's identity
and credentials; and a bearer-token API. NeoZen's sessions and role
assignments reference ``subjects``, which is why the host's users must be
subjects (see the Bring Your Own Model guide).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from litestar import Litestar, Request, Response, get, post
from litestar.exceptions import (
    NotAuthorizedException,
    PermissionDeniedException,
    TooManyRequestsException,
)
from litestar.params import FromPath
from litestar.testing import AsyncTestClient
from pwdlib import PasswordHash
from sqlalchemy import ForeignKey, String, event, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

import neozen.storage.sqlalchemy.schema  # ruff: ignore[unused-import]  side-effect: registers every table
from neozen.core.authz.models import ScopeType
from neozen.core.exceptions import NeoZenException
from neozen.core.factors.password import create_password_factor
from neozen.core.identifiers.email import create_email_identifier
from neozen.core.security import LockoutConfig, LockoutManager
from neozen.ext.litestar import (
    NeoZenConfig,
    NeoZenPlugin,
    get_current_user,
    login_required,
    login_user,
    logout_user,
)
from neozen.storage.sqlalchemy import SessionServiceFactory, role_service
from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.models import Session, Subject
from neozen.storage.sqlalchemy.repositories import SubjectRepository
from neozen.storage.sqlalchemy.security_models import RateLimitLock
from neozen.storage.sqlalchemy.security_repositories import (
    SQLAlchemyRateLimitStore,
)

HASHER = PasswordHash.recommended()


class HostBase(DeclarativeBase):
    """The host application's own metadata, which NeoZen never touches."""


class User(HostBase):
    """The host's user: its own id and columns, and the subject it refers to."""

    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    subject_id: Mapped[str] = mapped_column(
        ForeignKey(Subject.id, ondelete="CASCADE"), unique=True
    )
    account_id: Mapped[str] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None]


@dataclass(frozen=True)
class Provider:
    session_factory: async_sessionmaker[AsyncSession]
    app: Litestar


@pytest.fixture
async def provider() -> AsyncIterator[Provider]:
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _foreign_keys(dbapi_connection: object, _: object) -> None:
        dbapi_connection.execute("PRAGMA foreign_keys=ON")  # type: ignore[attr-defined]

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(HostBase.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    # OspoBox's throttle: ten consecutive failures lock for 30 minutes.
    lockout = LockoutManager(
        LockoutConfig(max_failed_attempts=10, progressive=False),
        SQLAlchemyRateLimitStore(session_factory),
    )

    async def load_user(subject_id: str) -> User | None:
        """The host's side of the boundary: the signed-in subject's `User`."""
        async with session_factory() as db:
            return await db.scalar(select(User).where(User.subject_id == subject_id))

    @post("/api/login")
    async def api_login(request: Request) -> dict[str, str]:
        data = await request.json()
        # Keyed by the address sent, so unknown ones lock like known ones.
        email = data["email"].lower()
        if (await lockout.is_locked(email)).is_locked:
            raise TooManyRequestsException
        async with session_factory() as db:
            subjects = SubjectRepository(session=db)
            factor = create_password_factor(
                create_email_identifier(subjects), subjects, HASHER
            )
            try:
                subject = await factor.authenticate({
                    "identifier": data["email"],
                    "password": data["password"],
                })
            except NeoZenException as e:
                await lockout.record_failed_attempt(email)
                raise NotAuthorizedException from e
        await lockout.record_success(email)
        # The session belongs to the subject; requests then load the `User`.
        return {"token": await login_user(request, None, subject)}

    @get("/api/me", guards=[login_required(redirect=False)])
    async def me(request: Request) -> dict[str, str]:
        user = await get_current_user(request)
        assert isinstance(user, User)
        return {
            "user_id": str(user.id),
            "subject_id": user.subject_id,
            "account_id": user.account_id,
        }

    @get("/api/accounts/{account_id:str}", guards=[login_required(redirect=False)])
    async def account(request: Request, account_id: FromPath[str]) -> dict[str, str]:
        user = await get_current_user(request)
        assert isinstance(user, User)
        async with session_factory() as db:
            roles = await role_service(db).get_subject_roles(
                user.subject_id, scope_type=ScopeType.TEAM, scope_id=account_id
            )
        if "owner" not in {role.name for role in roles}:
            raise PermissionDeniedException
        return {"account_id": account_id}

    @post("/api/logout", guards=[login_required(redirect=False)])
    async def api_logout(request: Request) -> Response:
        response = Response(content=None, status_code=204)
        await logout_user(request, response)
        return response

    config = NeoZenConfig(
        session_service=SessionServiceFactory(session_factory, "test-secret"),
        subject_loader=load_user,
    )
    app = Litestar(
        route_handlers=[api_login, me, account, api_logout],
        plugins=[NeoZenPlugin(config)],
    )
    yield Provider(session_factory, app)
    await engine.dispose()


async def _add_user(provider: Provider, *, account_id: str, owner: bool) -> str:
    async with provider.session_factory() as db:
        subject = await SubjectRepository(session=db).add(
            Subject(
                id=f"subject-{account_id}",
                email=f"alice@{account_id}.example",
                hashed_password=HASHER.hash("secret"),
            )
        )
        db.add(User(subject_id=subject.id, account_id=account_id))
        if owner:
            roles = role_service(db)
            await roles.create_role("owner", ["account:manage"])
            await roles.assign_role(
                subject.id, "owner", scope_type=ScopeType.TEAM, scope_id=account_id
            )
        await db.commit()
        return subject.id


async def _sign_in(client: AsyncTestClient, account_id: str) -> dict[str, str]:
    response = await client.post(
        "/api/login",
        json={"email": f"alice@{account_id}.example", "password": "secret"},
    )
    assert response.status_code == 201, response.text
    assert "set-cookie" not in response.headers
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.mark.anyio
async def test_bearer_request_sees_the_hosts_user(provider: Provider) -> None:
    subject_id = await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        headers = await _sign_in(client, "acme")
        response = await client.get("/api/me", headers=headers)
    me = response.json()
    assert (me["subject_id"], me["account_id"]) == (subject_id, "acme")
    assert UUID(me["user_id"])  # the host keeps its own ids


@pytest.mark.anyio
async def test_wrong_password_is_refused(provider: Provider) -> None:
    await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        response = await client.post(
            "/api/login", json={"email": "alice@acme.example", "password": "wrong"}
        )
    assert response.status_code == 401


@pytest.mark.anyio
async def test_account_role_is_scoped_to_its_account(provider: Provider) -> None:
    await _add_user(provider, account_id="acme", owner=True)
    async with AsyncTestClient(app=provider.app) as client:
        headers = await _sign_in(client, "acme")
        assert (await client.get("/api/accounts/acme", headers=headers)).is_success
        other = await client.get("/api/accounts/globex", headers=headers)
    assert other.status_code == 403


@pytest.mark.anyio
async def test_logout_revokes_the_bearer_token(provider: Provider) -> None:
    await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        headers = await _sign_in(client, "acme")
        assert (await client.post("/api/logout", headers=headers)).status_code == 204
        response = await client.get("/api/me", headers=headers)
    assert response.status_code == 401


@pytest.mark.anyio
async def test_deleting_the_subject_removes_user_and_sessions(
    provider: Provider,
) -> None:
    subject_id = await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        headers = await _sign_in(client, "acme")
        async with provider.session_factory() as db:
            await db.delete(await db.get(Subject, subject_id))
            await db.commit()
            users = await db.scalars(select(User).where(User.subject_id == subject_id))
            assert users.all() == []
            sessions = await db.scalars(
                select(Session).where(Session.subject_id == subject_id)
            )
            assert sessions.all() == []
        response = await client.get("/api/me", headers=headers)
    assert response.status_code == 401


async def _login(client: AsyncTestClient, password: str) -> int:
    response = await client.post(
        "/api/login", json={"email": "Alice@acme.example", "password": password}
    )
    return response.status_code


@pytest.mark.anyio
async def test_ten_failures_lock_the_account_until_the_lock_ends(
    provider: Provider,
) -> None:
    await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        assert {await _login(client, "wrong") for _ in range(10)} == {401}
        assert await _login(client, "secret") == 429  # the right one too

        async with provider.session_factory() as db:  # 30 minutes later
            await db.execute(
                update(RateLimitLock).values(
                    locked_until=datetime.now(UTC) - timedelta(seconds=1)
                )
            )
            await db.commit()
        assert await _login(client, "wrong") == 401  # counting starts over
        assert await _login(client, "secret") == 201


@pytest.mark.anyio
async def test_a_success_resets_the_failure_count(provider: Provider) -> None:
    await _add_user(provider, account_id="acme", owner=False)
    async with AsyncTestClient(app=provider.app) as client:
        for _ in range(9):
            await _login(client, "wrong")
        assert await _login(client, "secret") == 201
        assert await _login(client, "wrong") == 401
        assert await _login(client, "secret") == 201
