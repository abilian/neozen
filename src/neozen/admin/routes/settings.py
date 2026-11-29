"""Admin console settings pages: the configuration in force, read-only.

The console's own settings come from `AdminConfig`. The rest (social login,
OAuth server, email, the names users see) are the applications' settings,
read from `neozen.toml` when there is one: the console shows them but uses
none of them.
"""

from __future__ import annotations

import platform
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

from litestar import Request, Response, get, post
from litestar.di import NamedDependency
from litestar.params import FromPath
from sqlalchemy.engine import make_url

from neozen.admin.auth import current_admin, require_power_over
from neozen.admin.config import SESSION_MAX_AGE, AdminConfig
from neozen.admin.services import AdminService
from neozen.admin.web import (
    ADMIN_ERRORS,
    commit_audited,
    describe_error,
    flash,
    redirect,
    render_template,
)
from neozen.config import ConfigError
from neozen.config.loader import find_config_file, load_config
from neozen.core.email import templates as email_templates_module
from neozen.storage.sqlalchemy.schema import SCHEMA_REVISION

if TYPE_CHECKING:
    from neozen.config.types import NeoZenConfig
    from neozen.core.email.base import EmailMessage


@dataclass(frozen=True)
class FileSettings:
    """`neozen.toml` as found from the console's working directory."""

    path: Path | None
    config: NeoZenConfig | None
    error: str | None = None


def file_settings() -> FileSettings:
    """Read `neozen.toml`, if there is one; a broken one is reported, not raised."""
    try:
        path = find_config_file()
    except ConfigError as e:  # NEOZEN_CONFIG names a missing file
        return FileSettings(path=None, config=None, error=str(e))
    if path is None:
        return FileSettings(path=None, config=None)
    try:
        return FileSettings(path=path, config=load_config(path))
    except ConfigError as e:
        return FileSettings(path=path, config=None, error=str(e))


def _database(config: AdminConfig) -> str:
    return make_url(config.db_url).render_as_string(hide_password=True)


@get("/settings", sync_to_thread=False)
def settings(request: Request) -> Response:
    """Show the console's effective configuration, read-only."""
    config: AdminConfig = request.app.state.config
    return render_template(
        request,
        "settings/index.html",
        {
            "config": config,
            "database": _database(config),
            "session_max_age": SESSION_MAX_AGE,
        },
    )


@get("/settings/identity-providers")
async def identity_providers(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Where subjects come from: the console's database."""
    return render_template(
        request,
        "settings/identity_providers.html",
        {
            "database": _database(request.app.state.config),
            "stats": await service.get_dashboard_stats(),
        },
    )


@get("/settings/social-providers", sync_to_thread=False)
def social_providers(request: Request) -> Response:
    """The social login providers configured in `neozen.toml`."""
    return render_template(
        request, "settings/social_providers.html", {"file": file_settings()}
    )


@get("/settings/api-tokens")
async def api_tokens(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Every personal API token that still works, with its holder."""
    return render_template(
        request, "settings/api_tokens.html", {"tokens": await service.list_api_tokens()}
    )


@post("/settings/api-tokens/{token_id:str}/revoke")
async def revoke_api_token(
    request: Request, service: NamedDependency[AdminService], token_id: FromPath[str]
) -> Response:
    """Revoke a token, as the admin's doing."""
    admin = current_admin(request)
    try:
        owner = await service.get_api_token_owner(token_id)
        await require_power_over(service, admin, owner)
        await service.revoke_api_token(token_id, actor_id=admin.id)
        await commit_audited(request, service, subject_id=owner)
        flash(request, "API token revoked.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error revoking the token: {describe_error(e)}", "error")
    return redirect(request, "/settings/api-tokens")


@get("/settings/webhooks", sync_to_thread=False)
def webhooks(request: Request) -> Response:
    """Webhooks: NeoZen sends none."""
    return render_template(request, "settings/webhooks.html", {})


@get("/settings/oauth-clients")
async def oauth_clients(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """The registered OAuth clients and the OAuth server's settings."""
    return render_template(
        request,
        "settings/oauth_clients.html",
        {"clients": await service.list_oauth_clients(), "file": file_settings()},
    )


@get("/settings/branding", sync_to_thread=False)
def branding(request: Request) -> Response:
    """The names users see in authenticator apps, passkey prompts and emails."""
    return render_template(request, "settings/branding.html", {"file": file_settings()})


@get("/settings/email-templates", sync_to_thread=False)
def email_templates(request: Request) -> Response:
    """The built-in emails, rendered with sample values, and the email settings."""
    file = file_settings()
    app_name = file.config.email.from_name if file.config else "NeoZen"
    return render_template(
        request,
        "settings/email_templates.html",
        {"file": file, "samples": sample_emails(app_name)},
    )


@get("/settings/health")
async def system_health(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Versions, the database's response and schema, what it holds."""
    config: AdminConfig = request.app.state.config
    return render_template(
        request,
        "settings/health.html",
        {
            "neozen_version": version("neozen"),
            "python_version": platform.python_version(),
            "database": _database(config),
            "dialect": make_url(config.db_url).get_dialect().name,
            "check": await service.check_database(),
            "expected_revision": SCHEMA_REVISION,
            "stats": await service.get_dashboard_stats(),
        },
    )


def sample_emails(app_name: str) -> list[tuple[str, EmailMessage]]:
    """Each built-in email, filled with sample values."""
    t = email_templates_module
    to = "user@example.com"
    later = datetime.now(UTC) + timedelta(hours=1)
    return [
        (
            "Password reset",
            t.password_reset_email(
                to=to,
                reset_url="https://example.com/reset?token=…",
                expires_at=later,
                app_name=app_name,
            ),
        ),
        (
            "Email verification",
            t.email_verification_email(
                to=to,
                verify_url="https://example.com/verify?token=…",
                expires_at=later,
                app_name=app_name,
            ),
        ),
        (
            "Email change",
            t.email_change_email(
                to=to,
                confirm_url="https://example.com/email/confirm?token=…",
                expires_at=later,
                app_name=app_name,
            ),
        ),
        (
            "Email changed",
            t.email_changed_email(
                to="old@example.com", new_email=to, app_name=app_name
            ),
        ),
        (
            "Sign-in link",
            t.magic_link_email(
                to=to,
                link_url="https://example.com/magic-login?token=…",
                lifetime=timedelta(minutes=15),
            ),
        ),
        (
            "One-time code",
            t.email_otp_email(
                to=to, code="123456", lifetime=timedelta(minutes=10), app_name=app_name
            ),
        ),
        (
            "Account locked",
            t.account_lockout_email(
                to=to,
                locked_until=later,
                failed_attempts=5,
                ip_address="203.0.113.7",
                app_name=app_name,
            ),
        ),
        (
            "Breached password",
            t.compromised_password_email(to=to, app_name=app_name),
        ),
    ]
