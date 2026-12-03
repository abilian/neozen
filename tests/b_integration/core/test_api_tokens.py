"""Personal API tokens: issued, validated, listed and revoked, and audited."""

from __future__ import annotations

import json
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.admin.services import AdminService
from neozen.core.api_tokens import (
    ApiTokenExpiredError,
    ApiTokenNotFoundError,
    ApiTokenRevokedError,
    ApiTokenService,
    hash_api_token,
    token_bound,
    token_grant,
    token_scopes,
)
from neozen.core.audit import AuditActions
from neozen.core.authz import TokenGrant, organization, resource
from neozen.core.organizations import APPLICATION
from neozen.storage.sqlalchemy import ApiTokenServiceFactory, api_token_service
from neozen.storage.sqlalchemy.models import ApiToken, Subject
from neozen.storage.sqlalchemy.oauth_models import OAuthClient, OAuthRefreshToken
from neozen.storage.sqlalchemy.repositories import ApiTokenRepository
from neozen.storage.sqlalchemy.security_models import AuditLog
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyAuditRecorder
from tests.concurrency import at_once
from tests.conftest import MockStorage

pytestmark = pytest.mark.anyio

PREFIX = "nzt_"
IN_A_YEAR = datetime.now(UTC) + timedelta(days=365)


@pytest.fixture
async def session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        session.add_all(Subject(id=s, email=f"{s}@example.com") for s in ("ann", "bob"))
        await session.flush()
        yield session


@pytest.fixture
def tokens(session: AsyncSession) -> ApiTokenService[Any]:
    return api_token_service(session)


async def _audit(session: AsyncSession) -> list[tuple[str, str | None, str | None]]:
    rows = await session.scalars(select(AuditLog).order_by(AuditLog.timestamp))
    return [(r.action, r.subject_id, r.actor_id) for r in rows]


async def test_a_token_opens_until_revoked(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    token, secret = await tokens.issue(
        "ann",
        "dashboard",
        prefix=PREFIX,
        expires_at=IN_A_YEAR,
        actor_id="ann",
        scopes=["read", "export", "read"],
    )

    assert secret.startswith(PREFIX)
    assert (await tokens.validate(secret)).id == token.id
    assert token_scopes(token) == {"read", "export"}
    assert secret.startswith(token.hint)
    assert len(token.hint) == len(PREFIX) + 6
    # Only the hash is kept.
    row = await session.get_one(ApiToken, token.id)
    assert secret not in {row.token_hash, row.hint, row.scopes, row.name}

    await tokens.revoke(token.id, actor_id=APPLICATION)

    with pytest.raises(ApiTokenRevokedError):
        await tokens.validate(secret)
    assert await _audit(session) == [
        ("api_token_issue", "ann", "ann"),
        ("api_token_revoke", "ann", None),
    ]
    issued = await session.scalar(
        select(AuditLog.details).where(AuditLog.action == "api_token_issue")
    )
    assert issued is not None
    assert json.loads(issued) == {
        "name": "dashboard",
        "scopes": ["export", "read"],
        "expires_at": IN_A_YEAR.isoformat(),
    }


async def test_unknown_and_expired_tokens_open_nothing(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    token, secret = await tokens.issue(
        "ann", "cron", prefix=PREFIX, expires_at=IN_A_YEAR, actor_id="ann"
    )
    row = await session.get_one(ApiToken, token.id)
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)

    with pytest.raises(ApiTokenExpiredError):
        await tokens.validate(secret)
    with pytest.raises(ApiTokenNotFoundError):
        await tokens.validate(secret + "x")
    with pytest.raises(ApiTokenNotFoundError):
        await tokens.validate("")


async def test_a_token_without_expiry_lasts(tokens: ApiTokenService[Any]) -> None:
    token, secret = await tokens.issue(
        "ann", "ci", prefix=PREFIX, expires_at=None, actor_id="ann"
    )

    assert token.expires_at is None
    assert (await tokens.validate(secret)).id == token.id


@pytest.mark.parametrize(
    ("ago", "written"),
    [(None, True), (timedelta(seconds=30), False), (timedelta(minutes=2), True)],
    ids=["never used", "a moment ago", "minutes ago"],
)
async def test_last_use_is_written_once_a_minute(
    tokens: ApiTokenService[Any],
    session: AsyncSession,
    ago: timedelta | None,
    written: bool,
) -> None:
    token, secret = await tokens.issue(
        "ann", "loop", prefix=PREFIX, expires_at=None, actor_id="ann"
    )
    before = None if ago is None else datetime.now(UTC) - ago
    (await session.get_one(ApiToken, token.id)).last_used_at = before

    await tokens.validate(secret)

    after = (await session.get_one(ApiToken, token.id)).last_used_at
    assert (after != before) is written


async def test_lists_hold_the_tokens_that_open(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    kept, _ = await tokens.issue(
        "ann", "kept", prefix=PREFIX, expires_at=None, actor_id="ann"
    )
    revoked, _ = await tokens.issue(
        "ann", "revoked", prefix=PREFIX, expires_at=None, actor_id="ann"
    )
    expired, _ = await tokens.issue(
        "ann", "old", prefix=PREFIX, expires_at=IN_A_YEAR, actor_id="ann"
    )
    bobs, _ = await tokens.issue(
        "bob", "bob's", prefix=PREFIX, expires_at=None, actor_id="bob"
    )
    await tokens.revoke(revoked.id, actor_id="ann")
    (await session.get_one(ApiToken, expired.id)).expires_at = datetime.now(
        UTC
    ) - timedelta(days=1)

    assert {t.id for t in await tokens.list_tokens("ann")} == {kept.id}
    assert {t.id for t in await tokens.list_tokens()} == {kept.id, bobs.id}


async def test_revoking_all_of_a_person_s(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    secrets_ = [
        (
            await tokens.issue(
                "ann", name, prefix=PREFIX, expires_at=None, actor_id="ann"
            )
        )[1]
        for name in ("one", "two")
    ]
    _, bobs = await tokens.issue(
        "bob", "bob's", prefix=PREFIX, expires_at=None, actor_id="bob"
    )

    assert await tokens.revoke_all("ann", actor_id="bob") == 2
    assert await tokens.revoke_all("ann", actor_id="bob") == 0

    for secret in secrets_:
        with pytest.raises(ApiTokenRevokedError):
            await tokens.validate(secret)
    await tokens.validate(bobs)
    revocations = [a for a in await _audit(session) if a[0] == "api_token_revoke"]
    assert revocations == [("api_token_revoke", "ann", "bob")] * 2


async def test_revoking_twice_changes_nothing(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    token, _ = await tokens.issue(
        "ann", "one", prefix=PREFIX, expires_at=None, actor_id="ann"
    )
    await tokens.revoke(token.id, actor_id="ann")
    first = (await session.get_one(ApiToken, token.id)).revoked_at

    await tokens.revoke(token.id, actor_id="ann")

    assert (await session.get_one(ApiToken, token.id)).revoked_at == first
    assert [a[0] for a in await _audit(session)].count("api_token_revoke") == 1
    with pytest.raises(ApiTokenNotFoundError):
        await tokens.revoke("nope", actor_id="ann")


async def test_revoking_at_once_revokes_once(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Both read it in force, and both revoked it and wrote it in the log."""
    async with session_factory() as session:
        session.add(Subject(id="ann", email="ann@example.com"))
        await session.flush()
        token, _ = await api_token_service(session).issue(
            "ann", "one", prefix=PREFIX, expires_at=None, actor_id="ann"
        )
        await session.commit()
    both_read = anyio.Event()
    reads = 0

    class Held(ApiTokenRepository):
        async def get_one_by(self, **filters: Any) -> ApiToken:
            nonlocal reads
            found = await super().get_one_by(**filters)
            reads += 1
            if reads == 2:
                both_read.set()
            await both_read.wait()
            return found

    async def revoke() -> None:
        async with session_factory() as session:
            service = ApiTokenService(
                Held(session=session), audit=SQLAlchemyAuditRecorder(session)
            )
            await service.revoke(token.id, actor_id="ann")
            await session.commit()

    await at_once(revoke, revoke)

    async with session_factory() as session:
        assert [a[0] for a in await _audit(session)].count("api_token_revoke") == 1


@pytest.mark.parametrize(
    ("secret", "scopes"),
    [
        # analytics: no prefix, SHA-256 of the secret.
        (secrets.token_urlsafe(32), ""),
        # aipress24: its own prefix, without NeoZen's checksum, and scopes.
        ("a24_" + secrets.token_urlsafe(32), "read:events write:events"),
    ],
    ids=["analytics", "aipress24"],
)
async def test_tokens_an_application_made_move_as_they_are(
    tokens: ApiTokenService[Any], session: AsyncSession, secret: str, scopes: str
) -> None:
    session.add(
        ApiToken(
            id="moved",
            subject_id="ann",
            name="moved",
            token_hash=hash_api_token(secret),
            hint=secret[:10],
            scopes=scopes,
            created_at=datetime.now(UTC) - timedelta(days=30),
            expires_at=IN_A_YEAR,
        )
    )
    await session.flush()

    token = await tokens.validate(secret)

    assert token.id == "moved"
    assert token_scopes(token) == set(scopes.split())


async def test_a_subject_s_deletion_takes_its_tokens(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    await tokens.issue("ann", "one", prefix=PREFIX, expires_at=None, actor_id="ann")
    await session.delete(await session.get_one(Subject, "ann"))
    await session.flush()

    assert await tokens.list_tokens() == []


@pytest.mark.parametrize(
    ("name", "scopes", "expires_at", "said"),
    [
        ("", (), None, "name"),
        ("x" * 129, (), None, "name"),
        ("ok", ("read write",), None, "scope"),
        ("ok", ("",), None, "scope"),
        ("ok", (), datetime.now(UTC) - timedelta(days=1), "past"),
    ],
    ids=["no name", "a long name", "a space", "an empty scope", "past"],
)
async def test_what_issuing_refuses(
    tokens: ApiTokenService[Any],
    session: AsyncSession,
    name: str,
    scopes: tuple[str, ...],
    expires_at: datetime | None,
    said: str,
) -> None:
    with pytest.raises(ValueError, match=said):
        await tokens.issue(
            "ann",
            name,
            prefix=PREFIX,
            expires_at=expires_at,
            actor_id="ann",
            scopes=scopes,
        )

    assert await tokens.list_tokens() == []
    assert await _audit(session) == []


async def test_a_prefix_is_required(tokens: ApiTokenService[Any]) -> None:
    with pytest.raises(ValueError, match="prefix"):
        await tokens.issue("ann", "script", prefix="", expires_at=None, actor_id="ann")


async def test_deactivating_in_the_console_ends_them(
    tokens: ApiTokenService[Any], session: AsyncSession
) -> None:
    admin = AdminService(session)
    await tokens.issue("ann", "script", prefix=PREFIX, expires_at=None, actor_id="ann")
    await tokens.issue("bob", "script", prefix=PREFIX, expires_at=None, actor_id="bob")

    session.add(OAuthClient(client_id="app", client_name="App", redirect_uris="[]"))
    await session.flush()
    refresh = OAuthRefreshToken(
        token_hash="rt",
        client_id="app",
        subject_id="ann",
        scope="openid",
        created_at=datetime.now(UTC),
    )
    session.add(refresh)

    await admin.update_subject("ann", email="ann@example.org")
    assert len(await tokens.list_tokens("ann")) == 1  # a new address ends nothing
    await admin.deactivate_subject("ann")
    await admin.activate_subject("ann")

    assert await tokens.list_tokens("ann") == []
    await session.refresh(refresh)
    assert refresh.revoked_at is not None  # an OAuth client's, too
    assert len(await tokens.list_tokens("bob")) == 1
    assert (await _audit(session))[-1] == (AuditActions.API_TOKEN_REVOKE, "ann", None)


async def test_the_factory_revokes_them_for_a_reset(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        session.add(Subject(id="ann", email="ann@example.com"))
        await session.flush()
        await api_token_service(session).issue(
            "ann", "script", prefix=PREFIX, expires_at=None, actor_id="ann"
        )
        await session.commit()

    revoked = await ApiTokenServiceFactory(session_factory, prefix=PREFIX).revoke_all(
        "ann", actor_id="ann"
    )

    assert revoked == 1
    async with session_factory() as session:
        tokens = api_token_service(session)
        assert await tokens.list_tokens("ann") == []


async def test_a_token_bound_to_a_place_reads_back_as_its_grant(
    tokens: ApiTokenService[Any],
) -> None:
    project = resource("project", "42")
    token, secret = await tokens.issue(
        "ann",
        "ci",
        prefix=PREFIX,
        expires_at=IN_A_YEAR,
        actor_id="ann",
        scopes=["issue:write", "reports"],
        bound=project,
    )

    grant = token_grant(await tokens.validate(secret))

    assert grant == TokenGrant(frozenset({"issue:write", "reports"}), project)
    assert token_bound(token) == project


@dataclass
class Plain:
    """A token model that keeps no place: `ApiTokenModel`'s fields alone."""

    id: str
    subject_id: Any
    name: str
    token_hash: str
    hint: str
    scopes: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class NoAudit:
    async def record(self, entry: Any) -> None:
        return None


async def test_a_model_without_the_place_columns_refuses_a_bound_token() -> None:
    tokens = ApiTokenService(MockStorage(Plain), audit=NoAudit())

    with pytest.raises(TypeError, match="BoundApiTokenModel"):
        await tokens.issue(
            "ann",
            "ci",
            prefix=PREFIX,
            expires_at=None,
            actor_id="ann",
            bound=organization("a"),
        )
