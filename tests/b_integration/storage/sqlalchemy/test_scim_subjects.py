"""What SCIM's changes to a person end: their sessions, their verified address."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.scim.models import User
from neozen.core.session import SessionRevokedError, SessionService
from neozen.storage.sqlalchemy import SubjectRepository, api_token_service
from neozen.storage.sqlalchemy.oauth_models import OAuthClient, OAuthRefreshToken
from neozen.storage.sqlalchemy.repositories import SessionRepository
from neozen.storage.sqlalchemy.scim import SCIMSubjectAdapter

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]
HASHER = PasswordHash.recommended()
EMAIL = "ann@example.com"
PASSWORD = "a password of Ann's"


def _adapter(session: AsyncSession) -> SCIMSubjectAdapter:
    return SCIMSubjectAdapter(SubjectRepository(session=session), HASHER)


def _sessions(session: AsyncSession) -> SessionService[Any]:
    return SessionService(SessionRepository(session=session), hash_key="k" * 32)


async def _signed_in(session_factory: Sessions) -> tuple[str, str]:
    """Ann, provisioned with a password, and a session of hers."""
    async with session_factory() as session:
        ann = await _adapter(session).create(
            User(id=None, user_name=EMAIL, password=PASSWORD)
        )
        token = await _sessions(session).create_session(ann.id)
        await session.commit()
    assert ann.id is not None
    return ann.id, token


async def _update(session_factory: Sessions, ann_id: str, **change: Any) -> None:
    async with session_factory() as session:
        user = User(id=ann_id, user_name=change.pop("user_name", EMAIL), **change)
        await _adapter(session).update(ann_id, user)
        await session.commit()


async def _still_valid(session_factory: Sessions, token: str) -> bool:
    async with session_factory() as session:
        try:
            await _sessions(session).validate_session(token, update_activity=False)
        except SessionRevokedError:
            return False
    return True


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"active": False}, id="deactivated"),
        pytest.param({"password": "another password"}, id="new password"),
    ],
)
async def test_her_sessions_end(session_factory: Sessions, change: dict) -> None:
    ann_id, token = await _signed_in(session_factory)

    await _update(session_factory, ann_id, **change)
    await _update(session_factory, ann_id, active=True)  # reactivated, or as she was

    assert not await _still_valid(session_factory, token)


async def test_deleting_her_ends_them(session_factory: Sessions) -> None:
    ann_id, token = await _signed_in(session_factory)

    async with session_factory() as session:
        await _adapter(session).delete(ann_id)
        await session.commit()

    assert not await _still_valid(session_factory, token)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({}, id="nothing"),
        pytest.param({"password": PASSWORD}, id="the same password"),
    ],
)
async def test_a_sync_that_changes_nothing_ends_nothing(
    session_factory: Sessions, change: dict
) -> None:
    ann_id, token = await _signed_in(session_factory)

    await _update(session_factory, ann_id, **change)

    assert await _still_valid(session_factory, token)


async def test_reactivating_ends_what_was_left_open(session_factory: Sessions) -> None:
    """An account deactivated before 0.13.1 kept its sessions."""
    ann_id, token = await _signed_in(session_factory)
    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        await subjects.update_obj(await subjects.get_one_by(id=ann_id), is_active=False)
        await session.commit()

    await _update(session_factory, ann_id, active=True)

    assert not await _still_valid(session_factory, token)


async def test_a_new_address_is_not_verified(session_factory: Sessions) -> None:
    ann_id, _ = await _signed_in(session_factory)
    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        await subjects.update_obj(
            await subjects.get_one_by(id=ann_id), is_verified=True
        )
        await session.commit()

    await _update(session_factory, ann_id)
    async with session_factory() as session:
        same = await SubjectRepository(session=session).get_one_by(id=ann_id)
    assert same.is_verified
    await _update(session_factory, ann_id, user_name="ann@elsewhere.example")
    async with session_factory() as session:
        moved = await SubjectRepository(session=session).get_one_by(id=ann_id)

    assert (moved.email, moved.is_verified) == ("ann@elsewhere.example", False)


async def _a_token(session_factory: Sessions, ann_id: str) -> None:
    """An API token of Ann's, and an OAuth client's refresh token."""
    async with session_factory() as session:
        await api_token_service(session).issue(
            ann_id, "script", prefix="nzt_", expires_at=None, actor_id=ann_id
        )
        session.add(OAuthClient(client_id="app", client_name="App", redirect_uris="[]"))
        await session.flush()
        session.add(
            OAuthRefreshToken(
                token_hash="rt",
                client_id="app",
                subject_id=ann_id,
                scope="openid",
                created_at=datetime.now(UTC),
            )
        )
        await session.commit()


async def _tokens(session_factory: Sessions, ann_id: str) -> tuple[int, int]:
    """Ann's API tokens and OAuth refresh tokens that still work."""
    async with session_factory() as session:
        api = len(await api_token_service(session).list_tokens(ann_id))
        refresh = await session.get_one(OAuthRefreshToken, "rt")
        return api, int(refresh.revoked_at is None)


@pytest.mark.parametrize(
    ("change", "left"),
    [
        pytest.param({"active": False}, (0, 0), id="deactivated"),
        pytest.param({"password": "another password"}, (1, 1), id="new password"),
    ],
)
async def test_her_tokens_end_when_she_leaves(
    session_factory: Sessions, change: dict, left: tuple[int, int]
) -> None:
    """A script she runs outlives a new password; not her leaving."""
    ann_id, _ = await _signed_in(session_factory)
    await _a_token(session_factory, ann_id)

    await _update(session_factory, ann_id, **change)
    await _update(session_factory, ann_id, active=True)

    assert await _tokens(session_factory, ann_id) == left


async def test_deleting_her_ends_her_tokens(session_factory: Sessions) -> None:
    ann_id, _ = await _signed_in(session_factory)
    await _a_token(session_factory, ann_id)

    async with session_factory() as session:
        await _adapter(session).delete(ann_id)
        await session.commit()

    assert await _tokens(session_factory, ann_id) == (0, 0)
