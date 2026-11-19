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
from dataclasses import dataclass
from typing import Any

from litestar import Request, Response, Router, get, post
from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncEngine, async_scoped_session, async_sessionmaker

from neozen.admin.routes.auth import password_matches
from neozen.admin.web import flash, redirect, render_template
from neozen.config.factory import NeoZenFactory
from neozen.config.types import NeoZenConfig, OAuthServerConfig, SecurityConfig
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oidc import DefaultClaimsProvider
from neozen.core.repository import ClaimingRepositoryProtocol, RepositoryProtocol
from neozen.ext.litestar.oauth import create_oauth_router, create_oidc_router
from neozen.ext.litestar.rate_limit import get_client_ip
from neozen.storage import DoesNotExist
from neozen.storage.sqlalchemy import (
    ActiveSubjects,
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
from neozen.web.oauth.http import in_transaction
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
        email.lower(),
        action="signin",
    )
    if not (await attempt.check()).allowed:
        return _signin_failed(request, target, "Too many failed sign-ins. Try later.")
    async with request.app.state.session_factory() as session:
        try:
            subject = await SubjectRepository(session=session).get_one_by(email=email)
        except DoesNotExist:
            subject = None
    hashed = subject.hashed_password if subject else None
    matches = await password_matches(form.get("password", ""), hashed)
    await attempt.record(success=matches and subject is not None)
    if not matches or subject is None or not subject.is_active:
        return _signin_failed(request, target, "Invalid email or password.")
    request.session[END_USER_KEY] = subject.id
    return Response(content=None, status_code=303, headers={"Location": target})


def _signin_failed(request: Request, target: str, message: str) -> Response:
    flash(request, message, "error")
    return redirect(request, f"/signin?next={target}")


@dataclass(frozen=True)
class _Stores:
    """The OAuth stores, typed as the core's repository protocols.

    ken: with Any: the SQL OAuth models don't subclass the core OAuth base
    classes the services' type variables are bound to (an API cleanup item).
    """

    clients: RepositoryProtocol[Any]
    grants: RepositoryProtocol[Any]
    codes: ClaimingRepositoryProtocol[Any]
    access_tokens: RepositoryProtocol[Any]
    refresh_tokens: ClaimingRepositoryProtocol[Any]

    @classmethod
    def on(cls, sessions: async_scoped_session) -> _Stores:
        """The SQL stores, on the per-request session proxy."""
        return cls(
            OAuthClientRepository(session=sessions),
            OAuthGrantRepository(session=sessions),
            OAuthAuthorizationCodeRepository(session=sessions),
            OAuthAccessTokenRepository(session=sessions),
            OAuthRefreshTokenRepository(session=sessions),
        )


class _ActiveSubjects:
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
    stores = _Stores.on(sessions)
    client_service = OAuthClientService(
        stores.clients,
        PasswordHash.recommended(),
        grant_repository=stores.grants,
        authorization_code_repository=stores.codes,
        access_token_repository=stores.access_tokens,
        refresh_token_repository=stores.refresh_tokens,
    )
    token_service = factory.create_oauth_token_service(
        stores.clients,
        stores.codes,
        stores.access_tokens,
        stores.refresh_tokens,
        subject_status=ActiveSubjects(session_factory),
    )
    load_subject = create_subject_loader(session_factory)
    claims = DefaultClaimsProvider(_ActiveSubjects(load_subject))

    async def signed_in(request: Request) -> str | None:
        """The end user's subject id, while that subject is active."""
        subject_id = request.session.get(END_USER_KEY)
        if subject_id is None or await load_subject(subject_id) is None:
            return None
        return subject_id

    userinfo_endpoint = UserInfoEndpoint(token_service, claims)

    @get("/userinfo", exclude_from_auth=True)
    async def userinfo(request: Request) -> Response:
        authorization = request.headers.get("Authorization")
        try:
            body = await in_transaction(
                transaction, lambda: userinfo_endpoint(authorization)
            )
        except UserInfoError as e:
            body, status, headers = e.to_response()
            return Response(content=body, status_code=status, headers=headers)
        return Response(content=body, media_type="application/json")

    oauth = create_oauth_router(
        client_service,
        token_service,
        factory.create_authorization_endpoint(
            client_service, stores.grants, stores.codes
        ),
        transaction=transaction,
        get_current_subject=signed_in,
        login_url="/signin",
        consent_template_func=_consent_page,
        id_token_generator=factory.create_id_token_generator(),
        claims_provider=claims,
    )
    oidc = create_oidc_router(
        DiscoveryEndpoint(factory.create_discovery_metadata(oauth_server.issuer or "")),
        JWKSEndpoint(factory.key_manager),
    )
    protocol = Router(
        path="/", route_handlers=[oauth, oidc], opt={"exclude_from_auth": True}
    )
    return [protocol, userinfo, signin_page, signin]
