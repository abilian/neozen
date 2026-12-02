"""Revoking all of a subject's tokens while a refresh commits.

A refresh that rotates a token holds it until it commits; the tokens it
issued must not outlive a revocation that ran meanwhile.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from pwdlib import PasswordHash
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.crypto import get_token_hash
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.exceptions import (
    AuthorizationCodeNotFoundError,
    RefreshTokenRevokedError,
)
from neozen.core.oauth.services import AccessTokenResult, OAuthTokenService
from neozen.storage.sqlalchemy.factories import end_oauth_tokens
from neozen.storage.sqlalchemy.oauth_models import (
    OAuthAccessToken,
    OAuthAuthorizationCode,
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
from tests.concurrency import at_once

pytestmark = pytest.mark.anyio

KEY = "k" * 32
CLIENT = "client-1"
SUBJECT = "subject-1"

type Sessions = async_sessionmaker[AsyncSession]


def token_service(session: AsyncSession) -> OAuthTokenService:
    return OAuthTokenService(
        client_repository=OAuthClientRepository(session=session),
        authorization_code_repository=OAuthAuthorizationCodeRepository(session=session),
        access_token_repository=OAuthAccessTokenRepository(session=session),
        refresh_token_repository=OAuthRefreshTokenRepository(session=session),
        token_hash_key=KEY,
        subject_status=None,
    )


async def a_client(
    session_factory: Sessions, *, code: bool = False, client_type: str = "public"
) -> None:
    """A client (a public one's refresh tokens rotate), with a code to
    exchange, or with a token pair whose refresh token is "rt-1"."""
    now = datetime.now(UTC)
    async with session_factory() as session:
        session.add(
            OAuthClient(
                client_id=CLIENT,
                client_name="c",
                client_type=client_type,
                redirect_uris='["https://rp.example/cb"]',
                allowed_grant_types="authorization_code refresh_token",
                is_active=True,
                created_at=now,
            )
        )
        await session.flush()
        if code:
            session.add(
                OAuthAuthorizationCode(
                    code=get_token_hash("the-code", key=KEY),
                    client_id=CLIENT,
                    subject_id=SUBJECT,
                    expires_at=now + timedelta(minutes=10),
                    response_type="code",
                    scope="openid",
                )
            )
        else:
            session.add_all([
                OAuthAccessToken(
                    token_hash=get_token_hash("at-1", key=KEY),
                    client_id=CLIENT,
                    subject_id=SUBJECT,
                    scope="openid",
                    expires_at=now + timedelta(hours=1),
                    created_at=now,
                ),
                OAuthRefreshToken(
                    token_hash=get_token_hash("rt-1", key=KEY),
                    client_id=CLIENT,
                    subject_id=SUBJECT,
                    scope="openid",
                    expires_at=now + timedelta(days=1),
                    created_at=now,
                    access_token_hash=get_token_hash("at-1", key=KEY),
                ),
            ])
        await session.commit()


async def refresh(
    session: AsyncSession, refresh_token: str, *, rotate: bool = True
) -> AccessTokenResult:
    service = token_service(session)
    service.rotate_refresh_tokens = rotate
    stored = await service.validate_refresh_token(refresh_token, CLIENT)
    client = await service.get_client(CLIENT)
    return await service.refresh_access_token(stored, client, stored.scope)


async def live_tokens(session_factory: Sessions) -> tuple[int, int]:
    """How many access and refresh tokens are live."""
    async with session_factory() as session:
        counts = [
            await session.scalar(
                select(func.count())
                .select_from(model)
                .where(model.revoked_at.is_(None))
            )
            for model in (OAuthAccessToken, OAuthRefreshToken)
        ]
    return counts[0] or 0, counts[1] or 0


async def while_refreshing(
    session_factory: Sessions,
    refresh_token: str,
    revoke: Callable[[AsyncSession], Awaitable[None]],
) -> None:
    """Run `revoke` while another transaction refreshes `refresh_token`, and
    commit that refresh once `revoke` has started (and, on PostgreSQL, waits
    on the token the refresh holds)."""
    async with session_factory() as refreshing, session_factory() as revoking:
        await refresh(refreshing, refresh_token)  # not committed

        async def revoker() -> None:
            await revoke(revoking)
            await revoking.commit()

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(revoker)
            await anyio.sleep(0.5)
            await refreshing.commit()


async def test_a_reused_refresh_token_leaves_no_token_live(
    session_factory: Sessions,
) -> None:
    await a_client(session_factory)
    async with session_factory() as session:
        rt2 = (await refresh(session, "rt-1")).new_refresh_token
        await session.commit()
    assert rt2 is not None

    async def reuse(session: AsyncSession) -> None:
        with pytest.raises(RefreshTokenRevokedError):
            await token_service(session).validate_refresh_token("rt-1", CLIENT)

    await while_refreshing(session_factory, rt2, reuse)
    assert await live_tokens(session_factory) == (0, 0)


async def test_a_replayed_code_leaves_no_token_live(
    session_factory: Sessions,
) -> None:
    await a_client(session_factory, code=True)
    async with session_factory() as session:
        service = token_service(session)
        code = await service.validate_authorization_code("the-code", CLIENT, None, None)
        pair = await service.exchange_authorization_code(
            code, await service.get_client(CLIENT)
        )
        await session.commit()
    assert pair.refresh_token is not None

    async def replay(session: AsyncSession) -> None:
        with pytest.raises(AuthorizationCodeNotFoundError):
            await token_service(session).validate_authorization_code(
                "the-code", CLIENT, None, None
            )

    await while_refreshing(session_factory, pair.refresh_token, replay)
    assert await live_tokens(session_factory) == (0, 0)


async def test_ending_a_subjects_tokens_leaves_none_live(
    session_factory: Sessions,
) -> None:
    await a_client(session_factory)

    async def end(session: AsyncSession) -> None:
        await end_oauth_tokens(session, SUBJECT)

    await while_refreshing(session_factory, "rt-1", end)
    assert await live_tokens(session_factory) == (0, 0)


async def test_withdrawing_consent_leaves_no_token(session_factory: Sessions) -> None:
    await a_client(session_factory)

    async def withdraw(session: AsyncSession) -> None:
        await OAuthClientService(
            client_repository=OAuthClientRepository(session=session),
            hasher=PasswordHash.recommended(),
            grant_repository=OAuthGrantRepository(session=session),
            authorization_code_repository=OAuthAuthorizationCodeRepository(
                session=session
            ),
            access_token_repository=OAuthAccessTokenRepository(session=session),
            refresh_token_repository=OAuthRefreshTokenRepository(session=session),
        ).revoke_grant(CLIENT, SUBJECT)

    await while_refreshing(session_factory, "rt-1", withdraw)
    async with session_factory() as session:
        for model in (OAuthAccessToken, OAuthRefreshToken):
            assert not (await session.scalars(select(model))).all()


async def test_revoking_a_refresh_token_that_doesnt_rotate_revokes_its_access_token(
    session_factory: Sessions,
) -> None:
    """It revoked the access token it was issued with, not those its
    refreshes gave since."""
    await a_client(session_factory, client_type="confidential")
    for _ in range(2):
        async with session_factory() as session:
            await refresh(session, "rt-1", rotate=False)
            await session.commit()

    async with session_factory() as session:
        assert await token_service(session).revoke_refresh_token("rt-1", CLIENT)
        await session.commit()

    assert await live_tokens(session_factory) == (0, 0)


async def test_a_refresh_token_revoked_during_its_refresh_leaves_no_token(
    session_factory: Sessions,
) -> None:
    """The refresh that read it live gave an access token nothing revoked."""
    await a_client(session_factory, client_type="confidential")
    async with session_factory() as refreshing:
        service = token_service(refreshing)
        service.rotate_refresh_tokens = False
        stored = await service.validate_refresh_token("rt-1", CLIENT)
        client = await service.get_client(CLIENT)

        async with session_factory() as revoking:
            assert await token_service(revoking).revoke_refresh_token("rt-1", CLIENT)
            await revoking.commit()

        with pytest.raises(RefreshTokenRevokedError):
            await service.refresh_access_token(stored, client, stored.scope)
        await refreshing.commit()

    assert await live_tokens(session_factory) == (0, 0)


async def test_a_revocation_after_the_swap_leaves_no_token(
    session_factory: Sessions,
) -> None:
    """Each call committing on its own, the revocation read the new access
    token, and the refresh, refused, left the one before live."""
    await a_client(session_factory, client_type="confidential")

    class RevokedAfterTheSwap(OAuthRefreshTokenRepository):
        async def exists(self, *filters: Any, **kwargs: Any) -> bool:
            await self.session.commit()
            async with session_factory() as revoking:
                service = token_service(revoking)
                assert await service.revoke_refresh_token("rt-1", CLIENT)
                await revoking.commit()
            return await super().exists(*filters, **kwargs)

    async with session_factory() as refreshing:
        service = token_service(refreshing)
        service.rotate_refresh_tokens = False
        service.refresh_token_repository = RevokedAfterTheSwap(session=refreshing)
        stored = await service.validate_refresh_token("rt-1", CLIENT)
        client = await service.get_client(CLIENT)
        with pytest.raises(RefreshTokenRevokedError):
            await service.refresh_access_token(stored, client, stored.scope)
        await refreshing.commit()

    assert await live_tokens(session_factory) == (0, 0)


async def test_refreshing_at_once_without_rotation_leaves_one_access_token(
    session_factory: Sessions,
) -> None:
    await a_client(session_factory, client_type="confidential")
    outcomes: list[str] = []

    async def refresh_once() -> None:
        async with session_factory() as session:
            try:
                await refresh(session, "rt-1", rotate=False)
                outcomes.append("refreshed")
            except RefreshTokenRevokedError:
                outcomes.append("refused")
            await session.commit()

    await at_once(refresh_once, refresh_once)

    assert "refreshed" in outcomes
    assert await live_tokens(session_factory) == (1, 1)
