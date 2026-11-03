"""Litestar OAuth 2.1 Server Routes.

Provides OAuth 2.1 server endpoints for Litestar applications.

Example:
    from litestar import Litestar, Router
    from neozen.ext.litestar.oauth import create_oauth_router

    oauth_router = create_oauth_router(
        client_service=client_service,
        token_service=token_service,
        authorization_endpoint=auth_endpoint,
        transaction=request_transaction(sessions),
    )
    app = Litestar(route_handlers=[oauth_router])
"""

from __future__ import annotations

import typing

from litestar import Request, Response, Router, get, post
from litestar.response import Redirect

from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.models import (
    OAuthAccessTokenModel,
    OAuthAuthorizationCodeModel,
    OAuthClientModel,
    OAuthGrantModel,
    OAuthRefreshTokenModel,
)
from neozen.core.oauth.services import OAuthTokenService
from neozen.core.oidc.claims import ClaimsProvider
from neozen.core.oidc.id_token import IDTokenGenerator
from neozen.web.oauth import (
    AuthorizationEndpoint,
    IntrospectionEndpoint,
    RevocationEndpoint,
    TokenEndpoint,
    parse_basic_auth,
)
from neozen.web.oauth.http import (
    NOT_SIGNED_IN,
    ConsentNeeded,
    HttpReply,
    LoginNeeded,
    Transaction,
    authorize_outcome,
    consent_page_missing,
    current_subject,
    in_transaction,
    introspection_reply,
    revocation_reply,
    token_reply,
)
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint

# The app's signed-in subject, from the request; sync or async.
type SubjectGetter = typing.Callable[[Request], typing.Any]


def _json_response(content: dict, status_code: int = 200) -> Response:
    """Create a JSON response."""
    return Response(
        content=content, status_code=status_code, media_type="application/json"
    )


def _error_response(error: str, description: str | None, status_code: int) -> Response:
    """Create an OAuth error response."""
    return _json_response(
        {"error": error, "error_description": description}, status_code
    )


def _response(reply: HttpReply) -> Response:
    if reply.body is None:
        return Response(content=None, status_code=reply.status, headers=reply.headers)
    response = _json_response(reply.body, reply.status)
    response.headers.update(reply.headers)
    return response


def _create_token_handler(
    token_ep: TokenEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the token endpoint handler."""

    @post("/token", exclude_from_csrf=True)
    async def token_handler(request: Request) -> Response:
        """OAuth 2.1 Token Endpoint."""
        form = await request.form()
        auth = request.headers.get("Authorization")
        return _response(
            await in_transaction(transaction, token_reply(token_ep, form, auth))
        )

    return token_handler


def _create_introspect_handler(
    introspection_ep: IntrospectionEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the introspection endpoint handler."""

    @post("/introspect", exclude_from_csrf=True)
    async def introspect_handler(request: Request) -> Response:
        """OAuth 2.1 Token Introspection Endpoint (RFC 7662)."""
        form = await request.form()
        auth = request.headers.get("Authorization")
        return _response(
            await in_transaction(
                transaction, introspection_reply(introspection_ep, form, auth)
            )
        )

    return introspect_handler


def _create_revoke_handler(
    revocation_ep: RevocationEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the revocation endpoint handler."""

    @post("/revoke", exclude_from_csrf=True)
    async def revoke_handler(request: Request) -> Response:
        """OAuth 2.1 Token Revocation Endpoint (RFC 7009)."""
        form = await request.form()
        auth = request.headers.get("Authorization")
        return _response(
            await in_transaction(
                transaction, revocation_reply(revocation_ep, form, auth)
            )
        )

    return revoke_handler


LoginRedirect = typing.Callable[[Request, dict[str, typing.Any]], Response]


def _session_login_redirect(login_url: str) -> LoginRedirect:
    """Default: stash the request in the session, redirect to `login_url`.

    Requires session middleware (NeoZen's or Litestar's).
    """

    def redirect(request: Request, params: dict[str, typing.Any]) -> Response:
        request.session["oauth_params"] = params
        return Redirect(path=login_url)

    return redirect


def _create_authorize_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: SubjectGetter | None,
    login_redirect: LoginRedirect,
    consent_template_func: typing.Callable[[Request, typing.Any], Response] | None,
    transaction: Transaction,
) -> typing.Callable:
    """Create the authorization endpoint GET handler."""

    @get("/authorize")
    async def authorize_handler(request: Request) -> Response:
        """OAuth 2.1 Authorization Endpoint."""
        payload = dict(request.query_params)
        subject = await current_subject(get_current_subject, request)
        response = await in_transaction(
            transaction,
            authorization_endpoint.handle_authorization_request(payload, subject),
        )
        outcome = authorize_outcome(response)
        if isinstance(outcome, LoginNeeded):
            return login_redirect(request, payload)
        if isinstance(outcome, ConsentNeeded):
            if consent_template_func:
                return consent_template_func(request, outcome.data)
            return _response(consent_page_missing(outcome.data))
        if isinstance(outcome, str):
            return Redirect(path=outcome)
        return _response(outcome)

    return authorize_handler


def _create_authorize_consent_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: SubjectGetter | None,
    transaction: Transaction,
) -> typing.Callable:
    """Create the authorization consent POST handler."""

    @post("/authorize", exclude_from_csrf=True)
    async def authorize_consent_handler(request: Request) -> Response:
        """Handle consent form submission (CSRF-checked by its consent_token)."""
        subject = await current_subject(get_current_subject, request)
        if not subject:
            return _response(NOT_SIGNED_IN)
        form = await request.form()
        response = await in_transaction(
            transaction, authorization_endpoint.handle_consent(dict(form), subject)
        )
        match authorize_outcome(response):
            case str(url):
                return Redirect(path=url)
            case HttpReply() as reply:
                return _response(reply)
            case _:  # handle_consent neither asks to sign in nor for consent
                return _response(NOT_SIGNED_IN)

    return authorize_consent_handler


def create_oauth_router[
    OC: OAuthClientModel,
    OG: OAuthGrantModel,
    OAC: OAuthAuthorizationCodeModel,
    OAT: OAuthAccessTokenModel,
    ORT: OAuthRefreshTokenModel,
](
    client_service: OAuthClientService[OC],
    token_service: OAuthTokenService[OC, OAC, OAT, ORT],
    authorization_endpoint: AuthorizationEndpoint[OC, OG, OAC] | None = None,
    *,
    transaction: Transaction,
    get_current_subject: SubjectGetter | None = None,
    login_url: str = "/login",
    login_redirect: LoginRedirect | None = None,
    consent_template_func: typing.Callable[[Request, typing.Any], Response]
    | None = None,
    id_token_generator: IDTokenGenerator | None = None,
    claims_provider: ClaimsProvider | None = None,
    path: str = "/oauth",
) -> Router:
    """Create a Litestar Router for OAuth 2.1 server endpoints.

    Args:
        client_service: Service for client management.
        token_service: Service for token operations.
        authorization_endpoint: Optional authorization endpoint.
        transaction: Wraps each request's work in a database transaction.
            `neozen.storage.sqlalchemy.request_transaction` provides it for
            SQLAlchemy; a backend that commits on its own passes
            `contextlib.nullcontext`.
        get_current_subject: Function to get current subject from request.
            It may return a `Subject` or the subject id as a string.
        login_url: URL to redirect unauthenticated users (used by the
            default `login_redirect`).
        login_redirect: `(request, authorization_params) -> Response`,
            called when nobody is signed in. The default stores the
            parameters in `request.session["oauth_params"]` and redirects
            to `login_url`, which needs session middleware; pass your own
            to carry the request another way (for instance in a `next`
            query parameter).
        consent_template_func: Function to render consent page.
        id_token_generator: When set, the token endpoint returns an
            `id_token` for requests with the `openid` scope.
        claims_provider: Claims for the ID token (scope-filtered standard
            claims plus the provider's `extra` claims).
        path: Router path prefix.

    Returns:
        Litestar Router with OAuth endpoints.
    """
    # Create endpoint adapters
    token_ep = TokenEndpoint(
        token_service,
        client_service,
        id_token_generator=id_token_generator,
        claims_provider=claims_provider,
    )
    introspection_ep = IntrospectionEndpoint(
        client_service=client_service, token_service=token_service
    )
    revocation_ep = RevocationEndpoint(
        client_service=client_service, token_service=token_service
    )

    # Build route handlers list
    route_handlers: list[typing.Any] = [
        _create_token_handler(token_ep, transaction),
        _create_introspect_handler(introspection_ep, transaction),
        _create_revoke_handler(revocation_ep, transaction),
    ]

    # Add authorization handlers if provided
    if authorization_endpoint:
        route_handlers.extend([
            _create_authorize_handler(
                authorization_endpoint,
                get_current_subject,
                login_redirect or _session_login_redirect(login_url),
                consent_template_func,
                transaction,
            ),
            _create_authorize_consent_handler(
                authorization_endpoint, get_current_subject, transaction
            ),
        ])

    return Router(path=path, route_handlers=route_handlers)


def create_oidc_router(discovery: DiscoveryEndpoint, jwks: JWKSEndpoint) -> Router:
    """Serve the OIDC discovery document and the JWKS under ``/.well-known``.

    Resource servers verify ID tokens and JWT access tokens against the
    JWKS, so mount this wherever the token endpoint is mounted.
    """

    @get("/openid-configuration")
    async def discovery_handler() -> Response:
        return _json_response(await discovery())

    @get("/jwks.json")
    async def jwks_handler() -> Response:
        return _json_response(await jwks())

    return Router(path="/.well-known", route_handlers=[discovery_handler, jwks_handler])


__all__ = [
    "LoginRedirect",
    "create_oauth_router",
    "create_oidc_router",
    "parse_basic_auth",
]
