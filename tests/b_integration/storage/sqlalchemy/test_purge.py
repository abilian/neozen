"""Purging expired rows: what goes, what stays."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.storage.sqlalchemy.models import ApiToken, Session, Subject
from neozen.storage.sqlalchemy.oauth_models import OAuthClient, OAuthRefreshToken
from neozen.storage.sqlalchemy.purge import purge_expired
from neozen.storage.sqlalchemy.security_models import MagicLinkToken

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)
CUTOFF = NOW - timedelta(days=7)


def _session(name: str, expires_at: datetime) -> Session:
    return Session(
        token_hash=name,
        subject_id="s",
        created_at=expires_at - timedelta(days=1),
        last_activity_at=expires_at - timedelta(days=1),
        expires_at=expires_at,
    )


def _api_token(
    name: str, expires_at: datetime | None, revoked_at: datetime | None = None
) -> ApiToken:
    return ApiToken(
        id=name,
        subject_id="s",
        name=name,
        token_hash=name,
        hint=name,
        scopes="",
        created_at=NOW - timedelta(days=400),
        expires_at=expires_at,
        revoked_at=revoked_at,
    )


def _refresh(name: str, expires_at: datetime | None) -> OAuthRefreshToken:
    return OAuthRefreshToken(
        token_hash=name,
        client_id="c",
        subject_id="s",
        scope="",
        expires_at=expires_at,
        created_at=NOW - timedelta(days=60),
    )


async def test_rows_expired_before_the_cutoff_go(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as db:
        db.add(Subject(id="s", email="s@example.com"))
        db.add(OAuthClient(client_id="c", client_name="C"))
        await db.flush()
        db.add_all([
            _session("old", NOW - timedelta(days=30)),
            _session("recently-expired", NOW - timedelta(days=1)),
            _session("live", NOW + timedelta(days=1)),
            _refresh("old", NOW - timedelta(days=30)),
            _refresh("never-expires", None),
            _api_token("old", NOW - timedelta(days=30)),
            _api_token("revoked", None, revoked_at=NOW - timedelta(days=30)),
            _api_token("recently-revoked", None, revoked_at=NOW - timedelta(days=1)),
            _api_token("never-expires", None),
            MagicLinkToken(
                id="m",
                subject_id="s",
                token_hash="m",
                email="s@example.com",
                created_at=NOW - timedelta(days=31),
                expires_at=NOW - timedelta(days=30),
            ),
        ])
        await db.commit()

    async with session_factory() as db:
        counts = await purge_expired(db, CUTOFF)
        await db.commit()

    async with session_factory() as db:
        sessions = set(await db.scalars(select(Session.token_hash)))
        refresh = set(await db.scalars(select(OAuthRefreshToken.token_hash)))
        links = list(await db.scalars(select(MagicLinkToken.id)))
        api_tokens = set(await db.scalars(select(ApiToken.id)))

    assert sessions == {"recently-expired", "live"}
    assert refresh == {"never-expires"}
    assert links == []
    assert api_tokens == {"recently-revoked", "never-expires"}
    assert counts["api_tokens"] == 2
    assert counts["sessions"] == counts["oauth_refresh_tokens"] == 1
    assert counts["magic_link_tokens"] == 1
    assert sum(counts.values()) == 5
