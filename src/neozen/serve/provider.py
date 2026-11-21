"""The OAuth 2.1 / OpenID Connect provider of `neozen serve`.

Mounted when `[oauth_server] enabled = true`: the OAuth endpoints under
`/oauth`, discovery and JWKS under `/.well-known`, UserInfo, and the two
pages end users see, sign-in and consent. The sign-in is kept in the
console's session, under its own key: signing in here makes nobody an
admin.

ponytail: a stopgap for running NeoZen on its own: no sign-out, no second
factor, no SCIM routes. Add them when a deployment needs them.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode

from litestar import Request, Response, Router, get, post, route
from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from neozen.admin.auth import password_stamp, rotate_session_id
from neozen.admin.routes.auth import SIGN_IN_ACTION, subject_for_password
from neozen.admin.web import flash, redirect, render_template
from neozen.config.factory import NeoZenFactory
from neozen.config.types import NeoZenConfig, OAuthServerConfig, SecurityConfig
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oidc import DefaultClaimsProvider
from neozen.ext.litestar.oauth import create_oauth_router, create_oidc_router
from neozen.ext.litestar.rate_limit import get_client_ip
from neozen.storage.sqlalchemy import (
    ActiveSubjects,
    SessionServiceFactory,
    Subject,
    SubjectRepository,
    create_subject_loader,
    request_sessions,
    request_transaction,
)
from neozen.storage.sqlalchemy.oauth_repositories import (
    OAuthAccessTokenRepository,
    OAuthAuthorizationCodeRepository,
    OAuthClientRepository,
    OAuthGrantRepository,
    OAuthRefreshTokenRepository,
)
from neozen.web.auth.redirects import local_path
from neozen.web.oauth.http import NO_STORE_HEADERS, in_transaction
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint, UserInfoEndpoint
from neozen.web.oidc.userinfo_endpoint import UserInfoError
from neozen.web.rate_limit import SignInAttempt

# The signed-in end user's subject id, in the console's session.
END_USER_KEY = "neozen_end_user"


@get("/signin", sync_to_thread=False, exclude_from_auth=True)
def signin_page(request: Request) -> Response:
    """The end users' sign-in form."""
    target = local_path(request.query_params.get("next")) or "/"
    return render_template(request, "serve/signin.html", {"next": target})


@post("/signin", exclude_from_auth=True)
async def signin(request: Request) -> Response:
    """Check the password, then go back to the authorization request."""
    form = await request.form()
    email = form.get("email", "").strip()
    target = local_path(form.get("next")) or "/"
    attempt = SignInAttempt.start(
        request.app.state.login_limiter,
        get_client_ip(request.scope),
        email,
        action=SIGN_IN_ACTION,
    )
    if not (await attempt.check()).allowed:
        return _signin_failed(request, target, "Too many failed sign-ins. Try later.")
    async with request.app.state.session_factory() as session:
        subject = await subject_for_password(
            SubjectRepository(session=session), email, form.get("password", "")
        )
    await attempt.record(success=subject is not None)
    if subject is None:
        return _signin_failed(request, target, "Invalid email or password.")
    # A NeoZen session, so revoking the subject's sessions (the console, a
    # password reset) ends this sign-in; the stamp ends it when the password
    # changes; the new session ID ends any ID planted before (fixation).
    token = await _end_user_sessions(request).create_session(
        subject.id,
        ip_address=get_client_ip(request.scope),
        user_agent=request.headers.get("user-agent"),
    )
    request.session.clear()  # one identity per session: no one else's stays
    request.session[END_USER_KEY] = {
        "token": token,
        "password_stamp": password_stamp(subject.hashed_password),
    }
    rotate_session_id(request)
    return Response(content=None, status_code=303, headers={"Location": target})


def _end_user_sessions(request: Request) -> SessionServiceFactory:
    """NeoZen's sessions, on the console's database and secret key."""
    state = request.app.state
    return SessionServiceFactory(state.session_factory, state.config.secret_key)


def _to_signin(request: Request, _params: dict[str, Any]) -> Response:
    """To the sign-in page and back, under the console's base path."""
    back = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return redirect(request, "/signin?" + urlencode({"next": back}))


def _signin_failed(request: Request, target: str, message: str) -> Response:
    flash(request, message, "error")
    return redirect(request, "/signin?" + urlencode({"next": target}))


class _ClaimsSubjects:
    """What `DefaultClaimsProvider` asks for: active subjects only."""

    def __init__(self, load: Callable[[str], Awaitable[Subject | None]]) -> None:
        self._load = load

    async def get_subject(self, subject_id: str) -> Subject | None:
        return await self._load(subject_id)


def _consent_page(request: Request, data: Any) -> Response:
    return render_template(request, "serve/consent.html", {"consent": data})


def provider_handlers(
    oauth_server: OAuthServerConfig, secret_key: str, engine: AsyncEngine
) -> list[Any]:
    """The provider's routes, on `engine` (the console's)."""
    factory = NeoZenFactory(
        NeoZenConfig(
            oauth_server=oauth_server, security=SecurityConfig(secret_key=secret_key)
        )
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    # Repositories built once, on a proxy giving each request its own session.
    sessions = request_sessions(session_factory)
    transaction = request_transaction(sessions)
    clients = OAuthClientRepository(session=sessions)
    grants = OAuthGrantRepository(session=sessions)
    codes = OAuthAuthorizationCodeRepository(session=sessions)
    access_tokens = OAuthAccessTokenRepository(session=sessions)
    refresh_tokens = OAuthRefreshTokenRepository(session=sessions)
    client_service = OAuthClientService(
        clients,
        PasswordHash.recommended(),
        grant_repository=grants,
        authorization_code_repository=codes,
        access_token_repository=access_tokens,
        refresh_token_repository=refresh_tokens,
    )
    token_service = factory.create_oauth_token_service(
        clients,
        codes,
        access_tokens,
        refresh_tokens,
        subject_status=ActiveSubjects(session_factory),
    )
    load_subject = create_subject_loader(session_factory)
    claims = DefaultClaimsProvider(_ClaimsSubjects(load_subject))

    async def signed_in(request: Request) -> str | None:
        """The end user's subject id, while that subject is active and its
        password the one it signed in with."""
        signed = request.session.get(END_USER_KEY)
        if signed is None:
            return None
        session = await _end_user_sessions(request).validate_session(signed["token"])
        if session is None:  # revoked or expired
            return None
        subject = await load_subject(session.subject_id)
        if subject is None:
            return None
        if password_stamp(subject.hashed_password) != signed["password_stamp"]:
            return None
        return subject.id

    userinfo_endpoint = UserInfoEndpoint(token_service, claims)

    # GET and POST (OIDC Core §5.3.1); the bearer token stands for CSRF.
    # With POST among its methods, Litestar would answer both with 201.
    @route(
        "/userinfo",
        http_method=["GET", "POST"],
        status_code=200,
        exclude_from_auth=True,
        exclude_from_csrf=True,
    )
    async def userinfo(request: Request) -> Response:
        authorization = request.headers.get("Authorization")
        try:
            body = await in_transaction(
                transaction, lambda: userinfo_endpoint(authorization)
            )
        except UserInfoError as e:
            body, status, headers = e.to_response()
            return Response(content=body, status_code=status, headers=headers)
        return Response(
            content=body, media_type="application/json", headers=NO_STORE_HEADERS
        )

    oauth = create_oauth_router(
        client_service,
        token_service,
        factory.create_authorization_endpoint(client_service, grants, codes),
        transaction=transaction,
        get_current_subject=signed_in,
        login_redirect=_to_signin,
        consent_template_func=_consent_page,
        id_token_generator=factory.create_id_token_generator(),
        claims_provider=claims,
    )
    oidc = create_oidc_router(
        DiscoveryEndpoint(factory.create_discovery_metadata()),
        JWKSEndpoint(factory.key_manager),
    )
    protocol = Router(
        path="/", route_handlers=[oauth, oidc], opt={"exclude_from_auth": True}
    )
    return [protocol, userinfo, signin_page, signin]
