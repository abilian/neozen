"""Admin console hardening: headers, own scripts, POST-only logout, bounded params."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from litestar.testing import TestClient

from neozen.admin.app import SECURITY_HEADERS, create_admin_app
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService
from neozen.admin.web import TEMPLATES_DIR
from neozen.core.audit.types import AuditActions

from .conftest import BASE_URL, SECRET_KEY, superadmin_client


def _app(tmp_path: Path):
    return create_admin_app(
        AdminConfig(
            db_url=f"sqlite+aiosqlite:///{tmp_path / 'a.db'}", secret_key=SECRET_KEY
        )
    )


def test_every_response_forbids_framing(tmp_path: Path) -> None:
    with TestClient(app=_app(tmp_path), base_url=BASE_URL) as client:
        response = client.get("/login")
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


def test_the_sign_in_page_gets_its_assets_from_the_console(tmp_path: Path) -> None:
    """Bundled and served by the console: a compromised CDN can't run there."""
    with TestClient(app=_app(tmp_path), base_url=BASE_URL) as client:
        page = client.get("/login").text
        assets = re.findall(r'(?:href|src)="(/static/[^"?]+)', page)

        assert {"/static/admin.css", "/static/admin.js"} <= set(assets)
        for asset in assets:  # before signing in
            assert client.get(asset).status_code == 200
    assert "script-src 'self'" in SECURITY_HEADERS["Content-Security-Policy"]


# Script-src 'self' refuses these.
_INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)|\son[a-z]+=", re.IGNORECASE)


@pytest.mark.parametrize(
    "template", sorted(TEMPLATES_DIR.rglob("*.html")), ids=lambda p: p.name
)
def test_templates_have_no_inline_script_or_remote_asset(template: Path) -> None:
    source = template.read_text()
    assert not _INLINE_SCRIPT.search(source)
    assert not re.search(r'(?:href|src)="(?:https?:)?//', source)


def test_logout_needs_a_post(tmp_path: Path) -> None:
    with superadmin_client(_app(tmp_path)) as client:
        assert client.get("/logout", follow_redirects=False).status_code == 405
        response = client.post("/logout", follow_redirects=False)
        assert response.headers["location"] == "/login"
        assert client.get("/", follow_redirects=False).status_code == 303


@pytest.mark.parametrize(
    "query", ["page=abc", "page=0", "per_page=0", "per_page=100000"]
)
def test_bad_pagination_is_a_client_error(tmp_path: Path, query: str) -> None:
    with superadmin_client(_app(tmp_path)) as client:
        response = client.get(f"/users?{query}")
    assert response.status_code == 400


def test_audit_page_must_be_a_number(tmp_path: Path) -> None:
    with superadmin_client(_app(tmp_path)) as client:
        assert client.get("/audit?page=x").status_code == 400


def test_impersonation_is_audited(tmp_path: Path) -> None:
    app = _app(tmp_path)
    admin = superadmin_client(app)

    async def create_target() -> str:
        async with app.state.session_factory() as session:
            subject = await AdminService(session).create_subject(email="u@x.org")
            await session.commit()
            return subject.id

    async def audit_entries() -> list[tuple[str, str | None, str | None]]:
        async with app.state.session_factory() as session:
            logs = await AdminService(session).list_audit_logs(event_type="admin")
            return [(e.action, e.actor_id, e.subject_id) for e in logs]

    with admin as client, client.portal() as portal:
        target = portal.call(create_target)
        client.post(f"/users/{target}/impersonate")
        client.post("/stop-impersonation")
        entries = portal.call(audit_entries)

    assert sorted(entries) == [
        (AuditActions.ADMIN_IMPERSONATE, admin.subject_id, target),
        (AuditActions.ADMIN_IMPERSONATE_END, admin.subject_id, target),
    ]


def test_detail_pages_render_and_writes_commit(tmp_path: Path) -> None:
    app = _app(tmp_path)

    async def seed() -> dict[str, str]:
        async with app.state.session_factory() as session:
            service = AdminService(session)
            user = await service.create_subject(email="u@x.org")
            group = await service.create_group("team")
            org = await service.create_organization("Acme", "acme")
            await service.create_role("editor", ["doc:write"])
            await service.assign_role_to_subject(user.id, "editor")
            await session.commit()
            return {"user": user.id, "group": group.id, "org": org.id}

    async def user_exists(user_id: str) -> bool:
        async with app.state.session_factory() as session:
            return await AdminService(session).subject_repo.exists(id=user_id)

    with superadmin_client(app) as client, client.portal() as portal:
        ids = portal.call(seed)
        for path in [
            f"/users/{ids['user']}",
            "/roles/editor",
            f"/groups/{ids['group']}",
            f"/organizations/{ids['org']}",
            "/sessions",
        ]:
            assert client.get(path).status_code == 200, path
        client.post(f"/users/{ids['user']}/delete")
        assert not portal.call(user_exists, ids["user"])


def test_expired_session_sends_htmx_polls_to_login(tmp_path: Path) -> None:
    with TestClient(app=_app(tmp_path), base_url=BASE_URL) as client:
        response = client.get(
            "/dashboard/stats", headers={"HX-Request": "true"}, follow_redirects=False
        )
    assert response.headers["HX-Redirect"] == "/login"


def test_admin_actions_and_exports_are_audited(tmp_path: Path) -> None:
    app = _app(tmp_path)

    async def create_user() -> str:
        async with app.state.session_factory() as session:
            subject = await AdminService(session).create_subject(email="=cmd@x.org")
            await session.commit()
            return subject.id

    async def actions() -> list[tuple[str, str | None]]:
        async with app.state.session_factory() as session:
            logs = await AdminService(session).list_audit_logs(event_type="admin")
            return sorted((e.action, e.subject_id) for e in logs)

    admin = superadmin_client(app)
    with admin as client, client.portal() as portal:
        user = portal.call(create_user)
        client.post(f"/users/{user}/deactivate")
        export = client.get("/users/export")
        logged = portal.call(actions)

    assert ("admin_deactivate_user", user) in logged
    assert ("admin_export_users", None) in logged
    assert export.headers["Cache-Control"] == "no-store"
    assert "'=cmd@x.org" in export.text


def test_deletions_are_audited_even_of_oneself(tmp_path: Path) -> None:
    app = _app(tmp_path)

    async def create_users() -> str:
        async with app.state.session_factory() as session:
            service = AdminService(session)
            user = await service.create_subject(email="user@x.org")
            other = await service.create_subject(email="other@x.org")
            await service.assign_role_to_subject(other.id, "superuser")
            await session.commit()
            return user.id

    async def deletions() -> set[tuple[str | None, str | None, object]]:
        async with app.state.session_factory() as session:
            logs = await AdminService(session).list_audit_logs(event_type="admin")
            return {
                (e.actor_id, e.subject_id, e.details["user_id"])
                for e in logs
                if e.action == "admin_delete_user"
            }

    admin = superadmin_client(app)
    with admin as client, client.portal() as portal:
        user = portal.call(create_users)
        client.post(f"/users/{user}/delete")
        assert portal.call(deletions) == {(admin.subject_id, None, user)}
        client.post(f"/users/{admin.subject_id}/delete")  # another superadmin stays
        logged = portal.call(deletions)

    # Gone, the admin is no longer named as the actor of either.
    assert logged == {(None, None, user), (None, None, admin.subject_id)}


def test_roles_pages_show_whole_permissions(tmp_path: Path) -> None:
    """They used to show the stored string one character at a time."""
    with superadmin_client(_app(tmp_path)) as client:
        listing = client.get("/roles").text
        detail = client.get("/roles/admin").text

    for page in (listing, detail):
        assert '<span class="badge">user:*</span>' in page
        assert '<span class="badge">u</span>' not in page
