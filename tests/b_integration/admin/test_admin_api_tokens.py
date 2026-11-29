"""The console's API tokens: every one that still works, a person's, revoked."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from litestar import Litestar
from litestar.testing import TestClient
from sqlalchemy import select

from neozen.admin import AdminConfig, create_admin_app
from neozen.admin.services import AdminService
from neozen.core.audit import AuditActions
from neozen.storage.sqlalchemy import api_token_service
from neozen.storage.sqlalchemy.security_models import AuditLog

from .conftest import SECRET_KEY, admin_client, superadmin_client

PREFIX = "nzt_"


@pytest.fixture
def app(db_url: str) -> Litestar:
    return create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))


def _run(
    client: TestClient, app: Litestar, work: Callable[[AdminService], Awaitable[Any]]
) -> Any:
    """Run `work` on the app's own database, from the test's thread."""

    async def commit() -> Any:
        async with app.state.session_factory() as session:
            result = await work(AdminService(session))
            await session.commit()
            return result

    with client.portal() as portal:
        return portal.call(commit)


def _people(client: TestClient, app: Litestar, *, boss: bool = False) -> None:
    """Ann with a token that never expires and one for a month, Bob with
    one; one of Ann's revoked, one expired. With `boss`, Bob is a superadmin."""

    async def run(service: AdminService) -> None:
        ann, bob = [
            (await service.create_subject(email=f"{n}@example.com")).id
            for n in ("ann", "bob")
        ]
        if boss:
            await service.assign_role_to_subject(bob, "superuser")
        tokens = api_token_service(service.session)
        in_a_month = datetime.now(UTC) + timedelta(days=30)
        for holder, name, expires_at in [
            (ann, "forever", None),
            (ann, "monthly", in_a_month),
            (bob, "bobs", in_a_month),
            (ann, "revoked", None),
            (ann, "expired", in_a_month),
        ]:
            token, _ = await tokens.issue(
                holder, name, prefix=PREFIX, expires_at=expires_at, actor_id=holder
            )
            if name == "revoked":
                await tokens.revoke(token.id, actor_id=holder)
            if name == "expired":
                await tokens.storage.update_obj(
                    token, expires_at=datetime.now(UTC) - timedelta(days=1)
                )

    _run(client, app, run)


def _working(client: TestClient, app: Litestar) -> list[str]:
    async def run(service: AdminService) -> list[str]:
        return sorted(t.name for t, _ in await service.list_api_tokens())

    return _run(client, app, run)


def _token_id(client: TestClient, app: Litestar, name: str) -> str:
    async def run(service: AdminService) -> str:
        [token] = [t for t, _ in await service.list_api_tokens() if t.name == name]
        return token.id

    return _run(client, app, run)


def test_the_page_lists_those_that_still_work(app: Litestar) -> None:
    with superadmin_client(app) as client:
        _people(client, app)

        page = client.get("/settings/api-tokens").text

    assert "ann@example.com" in page
    assert "bob@example.com" in page
    assert "forever" in page
    assert "monthly" in page
    assert "revoked" not in page
    assert "expired" not in page
    assert page.count('text-yellow-800">Never') == 1  # flagged: no expiry


def test_settings_link_to_it(app: Litestar) -> None:
    with superadmin_client(app) as client:
        page = client.get("/settings").text

    assert 'href="settings/api-tokens"' in page
    assert "api-keys" not in page


def test_an_admin_revokes_one(app: Litestar) -> None:
    holder = superadmin_client(app)
    with holder as client:
        _people(client, app)
        token_id = _token_id(client, app, "forever")

        response = client.post(f"/settings/api-tokens/{token_id}/revoke")

        assert response.status_code == 200
        assert _working(client, app) == ["bobs", "monthly"]

        async def audit(service: AdminService) -> list[tuple[str, str | None]]:
            rows = await service.session.scalars(
                select(AuditLog).where(AuditLog.resource_id == token_id)
            )
            return [(r.action, r.actor_id) for r in rows]

        assert (AuditActions.API_TOKEN_REVOKE, holder.subject_id) in _run(
            client, app, audit
        )


def test_a_persons_page_lists_theirs_and_revokes_them_all(app: Litestar) -> None:
    with superadmin_client(app) as client:
        _people(client, app)

        async def ann(service: AdminService) -> str:
            return (await service.subject_repo.get_one_by(email="ann@example.com")).id

        ann_id = _run(client, app, ann)
        page = client.get(f"/users/{ann_id}?tab=api-tokens").text
        assert "forever" in page
        assert "monthly" in page
        assert "bobs" not in page

        client.post(f"/users/{ann_id}/revoke-api-tokens")

        assert _working(client, app) == ["bobs"]


def test_a_plain_admin_cannot_revoke_a_superadmins(app: Litestar) -> None:
    with admin_client(app) as client:
        _people(client, app, boss=True)
        token_id = _token_id(client, app, "bobs")

        async def bob(service: AdminService) -> str:
            return (await service.subject_repo.get_one_by(email="bob@example.com")).id

        one = client.post(f"/settings/api-tokens/{token_id}/revoke")
        all_of_them = client.post(f"/users/{_run(client, app, bob)}/revoke-api-tokens")

        assert (one.status_code, all_of_them.status_code) == (403, 403)
        assert "bobs" in _working(client, app)
