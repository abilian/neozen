"""Admin console authentication: every route needs a real admin login."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import anyio
import httpx
import pytest
from litestar import Litestar
from litestar.testing import TestClient
from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from neozen.admin.app import LOGIN_LIMITS, ROUTE_HANDLERS, create_admin_app
from neozen.admin.auth import AdminRole, admin_role_for
from neozen.admin.config import AdminConfig
from neozen.admin.routes import security as security_routes
from neozen.admin.services import AdminService
from neozen.config import ConfigError
from neozen.core.factors.password_policy import PasswordPolicy
from neozen.core.security import RateLimitConfig
from neozen.serve import ServeConfig, build_serve_app
from neozen.storage.sqlalchemy.oauth_models import OAuthClient
from neozen.storage.sqlalchemy.schema import SCHEMA_REVISION

from .conftest import BASE_URL, SECRET_KEY, send_csrf_token, superadmin_client

HOST = urlsplit(BASE_URL).netloc

MEMORY_DB = "sqlite+aiosqlite:///:memory:"


def _create_subject(db_url: str, email: str, password: str, role: str) -> None:
    """Create a subject with a password and one role, outside the app."""

    async def run() -> None:
        engine = create_async_engine(db_url)
        async with async_sessionmaker(engine)() as session:
            service = AdminService(session)
            subject = await service.create_subject(
                email=email, password=PasswordHash.recommended().hash(password)
            )
            await service.assign_role_to_subject(subject.id, role)
            await session.commit()
        await engine.dispose()

    anyio.run(run)


def _password_is(db_url: str, email: str, password: str) -> bool:
    async def run() -> bool:
        engine = create_async_engine(db_url)
        async with async_sessionmaker(engine)() as session:
            subject = await AdminService(session).subject_repo.get_one_by(email=email)
        await engine.dispose()
        assert subject.hashed_password is not None
        return PasswordHash.recommended().verify(password, subject.hashed_password)

    return anyio.run(run)


def _login(client: TestClient, email: str, password: str) -> None:
    send_csrf_token(client)
    client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )


class TestAdminRoleFor:
    def test_superuser_is_superadmin(self) -> None:
        assert admin_role_for({"user", "superuser"}, "admin") == AdminRole.SUPERADMIN

    def test_required_role_is_admin(self) -> None:
        assert admin_role_for({"staff"}, "staff") == AdminRole.ADMIN

    def test_other_roles_get_no_access(self) -> None:
        assert admin_role_for({"user"}, "admin") is None


class TestSecretKey:
    @pytest.mark.parametrize("key", ["change-me-in-production", "s" * 31])
    def test_a_placeholder_or_short_key_is_refused(
        self, key: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(ConfigError, match="NEOZEN_SECRET_KEY"):
            create_admin_app(AdminConfig(db_url=MEMORY_DB, secret_key=key))
        monkeypatch.setenv("NEOZEN_DATABASE_URL", MEMORY_DB)
        monkeypatch.setenv("NEOZEN_SECRET_KEY", key)
        with pytest.raises(ConfigError, match="NEOZEN_SECRET_KEY"):
            create_admin_app()

    def test_the_key_can_come_from_neozen_toml(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "neozen.toml").write_text(
            f'[database]\nurl = "{MEMORY_DB}"\n'
            f'[security]\nsecret_key = "{SECRET_KEY}"\n'
        )
        monkeypatch.chdir(tmp_path)
        for name in ("NEOZEN_CONFIG", "NEOZEN_DATABASE_URL", "NEOZEN_SECRET_KEY"):
            monkeypatch.delenv(name, raising=False)

        assert create_admin_app().state.config.secret_key == SECRET_KEY


class TestAnonymousAccess:
    @pytest.mark.parametrize("path", ["/", "/users", "/audit"])
    def test_admin_routes_redirect_to_login(self, path: str, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            response = client.get(path, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/login"

    def test_mutating_route_is_refused(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            response = client.post("/users/some-id/delete", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/login"

    def test_login_page_is_public(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            response = client.get("/login")
        assert response.status_code == 200
        assert "admin123" not in response.text

    def test_serve_health_endpoints_are_public(
        self, db_url: str, tmp_path: Path
    ) -> None:
        app = build_serve_app(
            ServeConfig(
                db_url=db_url,
                session_dir=str(tmp_path / "sessions"),
                secret_key=SECRET_KEY,
                bootstrap_admin=False,
            )
        )
        with TestClient(app=app, base_url=BASE_URL) as client:
            assert client.get("/healthz").status_code == 200
            assert client.get("/readyz").status_code == 200
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303


class TestLogin:
    def test_bootstrap_credentials_log_in(
        self, capsys: pytest.CaptureFixture[str], db_url: str, tmp_path: Path
    ) -> None:
        app = build_serve_app(
            ServeConfig(
                db_url=db_url,
                session_dir=str(tmp_path / "sessions"),
                secret_key=SECRET_KEY,
                bootstrap_admin=True,
                bootstrap_admin_email="ops@example.com",
            )
        )
        with TestClient(app=app, base_url=BASE_URL) as client:
            match = re.search(r"password: (\S+)", capsys.readouterr().out)
            assert match is not None
            _login(client, "ops@example.com", match.group(1))
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 200

    def test_old_demo_credentials_are_rejected(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _login(client, "admin@admin.local", "admin123")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303

    def test_wrong_password_is_rejected(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "right", "admin")
            _login(client, "a@example.com", "wrong")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303

    def test_subject_without_admin_role_is_rejected(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "u@example.com", "secret", "user")
            _login(client, "u@example.com", "secret")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303

    def test_subject_with_admin_role_logs_in(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "secret")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 200


class TestPermissionToggleEscaping:
    def test_client_values_are_escaped(self, db_url: str) -> None:
        payload = """x' onmouseover='alert(1)' "><script>alert(1)</script>"""
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with superadmin_client(app) as client:
            client.post(
                "/roles/create",
                data={
                    "name": "editor",
                    "permissions": "post:read",
                    "description": payload,
                },
                follow_redirects=False,
            )
            toggled = client.post(
                "/permissions/toggle",
                data={"role_name": "editor", "permission": payload, "enabled": "true"},
            )
            page = client.get("/roles/editor")
        # Refused, so not echoed: what the toggle answers is checked first,
        # or "no <script>" holds whatever happened.
        assert "Invalid permission" in toggled.text
        # Echoed, escaped.
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
        assert "<script>alert(1)" not in page.text
        assert "onmouseover='" not in page.text

    def test_unknown_role_shows_generic_message(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with superadmin_client(app) as client:
            response = client.post(
                "/permissions/toggle",
                data={"role_name": "<b>nope</b>", "permission": "x", "enabled": "true"},
            )
        assert "Role not found" in response.text
        assert "<b>" not in response.text


def _deactivate(db_url: str, email: str) -> None:
    async def run() -> None:
        engine = create_async_engine(db_url)
        async with async_sessionmaker(engine)() as session:
            service = AdminService(session)
            subject = await service.subject_repo.get_one_by(email=email)
            await service.subject_repo.update_obj(subject, is_active=False)
            await session.commit()
        await engine.dispose()

    anyio.run(run)


class TestSessionLifecycle:
    def test_login_issues_a_new_session_id(self, db_url: str) -> None:
        """An ID planted before login must not become an admin session."""
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "wrong")  # creates a session (flash)
            planted = client.cookies.get("neozen_admin_session")
            assert planted
            _login(client, "a@example.com", "secret")
            assert client.cookies.get("neozen_admin_session") != planted

            client.cookies.set("neozen_admin_session", planted)
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303

    def test_a_visitor_leaves_nothing(self, db_url: str, tmp_path: Path) -> None:
        """Each request without a cookie left a file until the next restart."""
        sessions = tmp_path / "sessions"
        app = create_admin_app(
            AdminConfig(db_url=db_url, secret_key=SECRET_KEY, session_dir=sessions)
        )
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            for path in ("/login", "/users", "/healthz", "/nowhere"):
                client.get(path, follow_redirects=False)
                client.cookies.clear()
            send_csrf_token(client)
            client.post("/logout", follow_redirects=False)
            assert list(sessions.iterdir()) == []
            assert "neozen_admin_session" not in client.cookies

            # One for who signs in, gone when they sign out.
            _login(client, "a@example.com", "secret")
            assert client.get("/users").status_code == 200
            assert len(list(sessions.iterdir())) == 1
            page = client.post("/logout")
            assert "You have been logged out" in page.text
            assert list(sessions.iterdir()) == []
            assert client.cookies["neozen_admin_session"] == "null"
            # And again with it.
            assert "set-cookie" not in client.get("/login").headers
            assert list(sessions.iterdir()) == []

    def test_deactivated_admin_loses_access_at_once(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "secret")
            assert client.get("/users", follow_redirects=False).status_code == 200

            _deactivate(db_url, "a@example.com")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303


NEW_PASSWORD = "N3w-passw0rd"


def _change_password(
    client: TestClient, current: str, new: str, confirm: str | None = None
) -> httpx.Response:
    return client.post(
        "/account/password",
        data={
            "current_password": current,
            "new_password": new,
            "confirm_password": new if confirm is None else confirm,
        },
        follow_redirects=False,
    )


class TestChangePassword:
    def test_new_password_ends_the_other_sessions(self, db_url: str) -> None:
        config = AdminConfig(db_url=db_url, secret_key=SECRET_KEY)
        # One client, two sessions: two clients would run the app on two
        # event loops, which asyncpg's pooled connections refuse.
        with TestClient(app=create_admin_app(config), base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "secret")
            other = client.cookies[config.cookie_name]
            client.cookies.delete(config.cookie_name)
            _login(client, "a@example.com", "secret")

            response = _change_password(client, "secret", NEW_PASSWORD)
            assert response.headers["location"] == "/"
            assert client.get("/users", follow_redirects=False).status_code == 200
            client.cookies.delete(config.cookie_name)
            client.cookies.set(config.cookie_name, other, domain=HOST)
            assert client.get("/users", follow_redirects=False).status_code == 303

            client.cookies.delete(config.cookie_name)
            _login(client, "a@example.com", "secret")
            assert client.get("/users", follow_redirects=False).status_code == 303
            _login(client, "a@example.com", NEW_PASSWORD)
            assert client.get("/users", follow_redirects=False).status_code == 200

    @pytest.mark.parametrize(
        ("current", "new", "confirm", "message"),
        [
            pytest.param("wrong", NEW_PASSWORD, None, "is wrong", id="wrong"),
            pytest.param("secret", NEW_PASSWORD, "other", "do not match", id="typo"),
            pytest.param("secret", "short", None, "was refused", id="policy"),
        ],
    )
    def test_refused_change_keeps_the_old_password(
        self, current: str, new: str, confirm: str | None, message: str, db_url: str
    ) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "secret")

            response = _change_password(client, current, new, confirm)
            assert response.headers["location"] == "/account/password"
            assert message in client.get("/account/password").text

            client.cookies.clear()
            _login(client, "a@example.com", "secret")
            assert client.get("/users", follow_redirects=False).status_code == 200


class TestLoginLimits:
    def test_the_current_password_cant_be_guessed_either(self, db_url: str) -> None:
        """A stolen console session could try passwords without limit."""
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            _login(client, "a@example.com", "secret")
            for _ in range(LOGIN_LIMITS.max_attempts):
                _change_password(client, "wrong", NEW_PASSWORD)

            _change_password(client, "secret", NEW_PASSWORD)  # right, too late
            page = client.get("/account/password").text

        assert "Too many" in page
        assert _password_is(db_url, "a@example.com", "secret")

    def test_repeated_failures_pause_sign_in(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _create_subject(db_url, "a@example.com", "secret", "admin")
            for _ in range(LOGIN_LIMITS.max_attempts):
                _login(client, "a@example.com", "wrong")

            _login(client, "a@example.com", "secret")  # right, but too late
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303

    def test_unknown_email_is_refused(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with TestClient(app=app, base_url=BASE_URL) as client:
            _login(client, "nobody@example.com", "secret")
            response = client.get("/users", follow_redirects=False)
        assert response.status_code == 303


class TestCSRF:
    def _app(self, db_url: str) -> Litestar:
        return create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))

    def test_post_without_token_is_refused(self, db_url: str) -> None:
        with superadmin_client(self._app(db_url)) as client:
            del client.headers["x-csrftoken"]
            response = client.post(
                "/roles/create",
                data={"name": "editor", "permissions": "post:read"},
                follow_redirects=False,
            )
        assert response.status_code == 403

    def test_pages_carry_the_token(self, db_url: str) -> None:
        with superadmin_client(self._app(db_url)) as client:
            body = client.get("/roles/create").text
        token = re.search(r'name="_csrf_token" value="([^"]+)"', body)
        assert token
        assert f'"x-csrftoken": "{token.group(1)}"' in body


class TestErrorMessages:
    def test_duplicate_user_gets_a_plain_message(self, db_url: str) -> None:
        app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
        with superadmin_client(app) as client:
            form = {"email": "dup@example.com"}
            client.post("/users/create", data=form, follow_redirects=False)
            response = client.post("/users/create", data=form)
        assert "conflicts with an existing record" in response.text
        assert "UNIQUE" not in response.text
        assert "INSERT" not in response.text

    def test_readyz_hides_database_errors(self, db_url: str, tmp_path: Path) -> None:
        app = build_serve_app(
            ServeConfig(
                db_url=db_url,
                session_dir=str(tmp_path / "sessions"),
                secret_key=SECRET_KEY,
                bootstrap_admin=False,
            )
        )
        with TestClient(app=app) as client:
            broken = create_async_engine("sqlite+aiosqlite:////nonexistent/dir/x.db")
            app.state.session_factory = async_sessionmaker(broken)
            response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json() == {"status": "unavailable"}


def _static_get_paths() -> list[str]:
    return sorted({
        path
        for handler in ROUTE_HANDLERS
        if "GET" in (handler.http_methods or ())
        for path in handler.paths
        if "{" not in path
    })


# The pages that answer with a redirect, signed in.
_REDIRECTED = {"/login": 303, "/subjects": 303}


@pytest.mark.parametrize("path", _static_get_paths())
def test_every_admin_page_renders(path: str, db_url: str) -> None:
    """Catches broken templates (a missing macro import broke four pages)."""
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with superadmin_client(app) as client:
        response = client.get(path, follow_redirects=False)
    # Not "< 500": a broken sign-in would send every page to /login.
    assert response.status_code == _REDIRECTED.get(path, 200)


def test_detail_pages_render(db_url: str) -> None:
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    admin = superadmin_client(app)
    with admin as client:
        for path in (f"/users/{admin.subject_id}", "/roles/superuser"):
            assert client.get(path, follow_redirects=False).status_code == 200, path


def test_workers_share_sign_ins_through_the_session_dir(
    tmp_path: Path, db_url: str
) -> None:
    """Two app instances stand for two workers of `neozen serve`."""

    def worker() -> Litestar:
        return create_admin_app(
            AdminConfig(
                db_url=db_url,
                secret_key=SECRET_KEY,
                session_dir=tmp_path / "sessions",
            )
        )

    with TestClient(app=worker(), base_url=BASE_URL) as first:
        _create_subject(db_url, "a@example.com", "secret", "admin")
        _login(first, "a@example.com", "secret")
        cookies = dict(first.cookies)

    with TestClient(app=worker(), base_url=BASE_URL, cookies=cookies) as second:
        assert second.get("/users", follow_redirects=False).status_code == 200


def test_settings_pages_show_the_configuration_read_only(db_url: str) -> None:
    app = create_admin_app(
        AdminConfig(
            db_url=db_url,
            secret_key=SECRET_KEY,
            require_role="staff",
        )
    )
    with superadmin_client(app) as client:
        settings = client.get("/settings").text
        policies = client.get("/security/policies").text
    assert "staff" in settings
    assert "Not available for console sign-in" in policies
    assert str(LOGIN_LIMITS.max_attempts) in policies
    for page in (settings, policies):
        assert "Save" not in page
        assert 'type="number"' not in page


SETTINGS_TOML = """
[oauth.providers.github]
enabled = true
client_id = "gh-client-id"
client_secret = "gh-secret-never-shown"

[totp]
issuer = "Acme Accounts"

[email]
provider = "smtp"
from_name = "Acme"

[email.smtp]
host = "mail.acme.test"
password = "smtp-password-never-shown"
"""


def _add_oauth_client(db_url: str) -> None:
    async def run() -> None:
        engine = create_async_engine(db_url)
        async with async_sessionmaker(engine)() as session:
            session.add(
                OAuthClient(
                    client_id="billing-id",
                    client_name="Billing",
                    client_secret_hash="hash-never-shown",
                    redirect_uris='["https://billing.example.com/cb"]',
                )
            )
            await session.commit()
        await engine.dispose()

    anyio.run(run)


def test_settings_subpages_show_the_configuration_but_no_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    (tmp_path / "neozen.toml").write_text(SETTINGS_TOML)
    monkeypatch.setenv("NEOZEN_CONFIG", str(tmp_path / "neozen.toml"))
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with superadmin_client(app) as client:
        _add_oauth_client(db_url)
        pages = {
            path: client.get(path).text
            for path in (
                "/settings/social-providers",
                "/settings/oauth-clients",
                "/settings/branding",
                "/settings/email-templates",
                "/settings/health",
            )
        }

    assert "gh-client-id" in pages["/settings/social-providers"]
    assert "Billing" in pages["/settings/oauth-clients"]
    assert "https://billing.example.com/cb" in pages["/settings/oauth-clients"]
    assert "Acme Accounts" in pages["/settings/branding"]
    assert "mail.acme.test" in pages["/settings/email-templates"]
    assert "Reset" in pages["/settings/email-templates"]  # a sample email
    assert SCHEMA_REVISION in pages["/settings/health"]
    for page in pages.values():
        assert "never-shown" not in page
        assert "Save" not in page
        assert 'type="text"' not in page


def test_settings_subpages_without_a_configuration_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    monkeypatch.setenv("NEOZEN_CONFIG", str(tmp_path / "missing.toml"))
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    with superadmin_client(app) as client:
        page = client.get("/settings/branding").text

    assert "could not be read" in page


def _policy_rows(page: str) -> dict[str, str]:
    """The policies page's rows: label to value."""
    rows = re.findall(r"<dt[^>]*>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", page, re.DOTALL)
    return {label.strip(): value.strip() for label, value in rows}


@pytest.mark.parametrize(
    ("policy", "limits", "expected"),
    [
        (
            PasswordPolicy(),
            LOGIN_LIMITS,
            {
                "Breached password check": "Not done",
                "Password history": "Not checked",
                "Counted per": "client address and email",
            },
        ),
        (
            PasswordPolicy(check_hibp=True, password_history_count=5),
            RateLimitConfig(by_subject=False),
            {
                "Breached password check": "Done",
                "Password history": "Last 5 passwords refused",
                "Counted per": "client address",
            },
        ),
    ],
)
def test_policies_page_shows_the_policies_in_force(
    monkeypatch: pytest.MonkeyPatch,
    policy: PasswordPolicy,
    limits: RateLimitConfig,
    expected: dict[str, str],
    db_url: str,
) -> None:
    app = create_admin_app(AdminConfig(db_url=db_url, secret_key=SECRET_KEY))
    monkeypatch.setattr(security_routes, "ADMIN_PASSWORD_POLICY", policy)
    app.state.login_limiter = SimpleNamespace(config=limits)  # all the page reads
    with superadmin_client(app) as client:
        rows = _policy_rows(client.get("/security/policies").text)
    assert {label: rows[label] for label in expected} == expected
