"""Admin console sign-in, sign-out and password change."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

import anyio.to_thread
from litestar import Request, Response, get, post
from litestar.di import NamedDependency
from pwdlib import PasswordHash
from pwdlib.exceptions import HasherNotAvailable
from pwdlib.hashers.argon2 import Argon2Hasher

from neozen.admin.auth import (
    ADMIN_SESSION_KEY,
    AdminUser,
    admin_for_subject,
    clear_current_admin,
    get_current_admin,
    password_stamp,
    reload_admin,
    set_current_admin,
)
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService
from neozen.admin.web import (
    commit_audited,
    flash,
    redirect,
    render_template,
)
from neozen.core.factors.password import verify_hash
from neozen.core.factors.password_policy import (
    PasswordPolicy,
    PasswordPolicyValidator,
    PasswordPolicyViolation,
)
from neozen.ext.litestar.rate_limit import get_client_ip
from neozen.storage import DoesNotExist
from neozen.storage.sqlalchemy import Subject, SubjectRepository
from neozen.web.rate_limit import SignInAttempt

# -----------------------------------------------------------------------------
# Authentication
# -----------------------------------------------------------------------------


def _console_hasher() -> PasswordHash:
    """Argon2id, reading bcrypt too (with `neozen[password]`) for imported users.

    Flask-Security hashes need the application's salt: they verify through
    the password factor, not here.
    """
    try:
        from pwdlib.hashers.bcrypt import BcryptHasher  # ruff: ignore[import-outside-top-level]
    except HasherNotAvailable:
        return PasswordHash((Argon2Hasher(),))
    return PasswordHash((Argon2Hasher(), BcryptHasher()))


_password_hash = _console_hasher()
# The rate limit's action for a password sign-in, the console's and
# `neozen serve`'s alike: one password, one count, whichever door.
SIGN_IN_ACTION = "sign_in"
# Applied when an admin changes their own password.
ADMIN_PASSWORD_POLICY = PasswordPolicy()
# Checked when the email is unknown, so every failed login costs one hash
# and its timing doesn't reveal which accounts exist.
_DUMMY_HASH = _password_hash.hash("not a real password")


async def password_matches(password: str, hashed: str | None) -> bool:
    """Whether `password` matches; a hash no hasher reads matches nothing."""
    matches, _ = await verify_hash(_password_hash, password, hashed or _DUMMY_HASH)
    return matches and hashed is not None


async def subject_for_password(
    subjects: SubjectRepository, email: str, password: str
) -> Subject | None:
    """The active subject with this email and password, or None.

    The console's sign-in and `neozen serve`'s end users' both check here:
    an unknown email costs one hash too, so timing doesn't tell accounts.
    """
    try:
        subject = await subjects.get_one_by(email=email)
    except DoesNotExist:
        subject = None
    hashed = subject.hashed_password if subject else None
    if not await password_matches(password, hashed) or subject is None:
        return None
    return subject if subject.is_active else None


async def _authenticate_admin(
    service: AdminService, email: str, password: str, require_role: str
) -> AdminUser | None:
    """Return the admin for valid credentials, or None.

    The subject must exist, be active, have a password that matches, and
    hold a role that grants admin console access (see ``admin_role_for``).
    """
    subject = await subject_for_password(service.subject_repo, email, password)
    if subject is None:
        return None
    return await admin_for_subject(service, subject, require_role)


@get("/login", exclude_from_auth=True)
async def login_page(request: Request) -> Response:
    """Show login page, unless the session is still that of an admin."""
    admin_data = request.session.get(ADMIN_SESSION_KEY)
    if admin_data and await reload_admin(request, admin_data):
        return redirect(request, "/")
    return render_template(request, "auth/login.html")


@post("/login", exclude_from_auth=True)
async def login(request: Request, service: NamedDependency[AdminService]) -> Response:
    """Process login form."""
    form_data = await request.form()
    email = form_data.get("email", "").strip()
    password = form_data.get("password", "")
    config: AdminConfig = request.app.state.config
    attempt = SignInAttempt.start(
        request.app.state.login_limiter,
        get_client_ip(request.scope),
        email,
        action=SIGN_IN_ACTION,
    )
    if not (await attempt.check()).allowed:
        flash(request, "Too many failed sign-ins. Try again later.", "error")
        return redirect(request, "/login")

    admin = await _authenticate_admin(service, email, password, config.require_role)
    await attempt.record(success=admin is not None)
    await service.record_console_login(
        email=email,
        admin_id=admin.id if admin else None,
        ip_address=get_client_ip(request.scope),
    )
    await service.commit()

    if admin is None:
        flash(request, "Invalid email or password.", "error")
        return redirect(request, "/login")

    set_current_admin(request, admin)
    flash(request, f"Welcome back, {admin.name}!", "success")
    return redirect(request, "/")


@post("/logout", sync_to_thread=False, exclude_from_auth=True)
def logout(request: Request) -> Response:
    """Log out the current admin user."""
    if request.session:
        clear_current_admin(request)
        flash(request, "You have been logged out.", "info")
    return redirect(request, "/login")


@get("/account/password", sync_to_thread=False)
def change_password_page(request: Request) -> Response:
    """Show the form to change the signed-in admin's password."""
    return render_template(request, "auth/change_password.html")


@post("/account/password")
async def change_password(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Change the signed-in admin's password and end their other sessions."""
    form_data = await request.form()
    new_password = form_data.get("new_password", "")
    if new_password != form_data.get("confirm_password", ""):
        flash(request, "The new passwords do not match.", "error")
        return redirect(request, "/account/password")

    admin = get_current_admin(request)
    assert admin is not None  # AdminAuthMiddleware lets no one else in
    subject = await service.subject_repo.get_one_by(id=admin.id)
    # Counted with the sign-ins: a stolen session mustn't guess freely.
    attempt = SignInAttempt.start(
        request.app.state.login_limiter,
        get_client_ip(request.scope),
        admin.email,
        action=SIGN_IN_ACTION,
    )
    if not (await attempt.check()).allowed:
        flash(request, "Too many wrong passwords. Try again later.", "error")
        return redirect(request, "/account/password")
    current_password = form_data.get("current_password", "")
    matches = await password_matches(current_password, subject.hashed_password)
    await attempt.record(success=matches)
    if not matches:
        flash(request, "The current password is wrong.", "error")
        return redirect(request, "/account/password")
    try:
        await PasswordPolicyValidator(ADMIN_PASSWORD_POLICY).validate(new_password)
    except PasswordPolicyViolation as e:
        flash(request, f"The new password was refused: {e}.", "error")
        return redirect(request, "/account/password")

    hashed = await anyio.to_thread.run_sync(_password_hash.hash, new_password)
    await service.subject_repo.update_obj(
        subject, hashed_password=hashed, password_changed_at=datetime.now(UTC)
    )
    await service.revoke_all_subject_sessions(subject.id)
    await commit_audited(request, service)

    # Other console sessions keep the old stamp: AdminAuthMiddleware refuses
    # them. The sessions of the apps that sign in through NeoZen are revoked.
    set_current_admin(
        request, dataclasses.replace(admin, password_stamp=password_stamp(hashed))
    )
    flash(request, "Password changed. Your other sessions are signed out.", "success")
    return redirect(request, "/")
