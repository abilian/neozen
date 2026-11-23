"""Starlette OAuth 2.1 Server Routes.

Provides OAuth 2.1 server endpoints for Starlette applications.

Example:
    from starlette.applications import Starlette
    from starlette.routing import Mount
    from neozen.ext.starlette.oauth import create_oauth_routes

    oauth_routes = create_oauth_routes(
        client_service=client_service,
        token_service=token_service,
        authorization_endpoint=auth_endpoint,
        transaction=request_transaction(sessions),
    )
    app = Starlette(routes=[
        Mount("/oauth", routes=oauth_routes),
        ...
    ])
"""

from __future__ import annotations

import typing
from collections.abc import Collection
from urllib.parse import urlencode

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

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
from neozen.web.auth.redirects import login_url_with_next
from neozen.web.oauth import AuthorizationEndpoint, parse_basic_auth
from neozen.web.oauth.http import (
    CONSENT_PAGE_HEADERS,
    CONSENT_TOKEN,
    NOT_SIGNED_IN,
    ConsentNeeded,
    FormReply,
    HttpReply,
    LoginNeeded,
    OAuthEndpoints,
    Transaction,
    authorize_outcome,
    consent_page_missing,
    current_subject,
    in_transaction,
    introspection_reply,
    oauth_endpoints,
    one_value_each,
    revocation_reply,
    signed_in_at,
    token_reply,
)
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint

# The app's signed-in subject, from the request; sync or async.
type SubjectGetter = typing.Callable[[Request], typing.Any]

# Where to send a visitor who isn't signed in: (request, authorization
# params) -> response.
type LoginRedirect = typing.Callable[[Request, dict[str, typing.Any]], Response]


def _response(reply: HttpReply) -> Response:
    if reply.body is None:
        return Response(status_code=reply.status, headers=reply.headers)
    return JSONResponse(reply.body, status_code=reply.status, headers=reply.headers)


def _form_handler(reply: FormReply, endpoints: OAuthEndpoints) -> typing.Callable:
    """A token, introspection or revocation handler: the form, then `reply`."""

    async def handler(request: Request) -> Response:
        form = one_value_each((await request.form()).multi_items())
        if isinstance(form, HttpReply):
            return _response(form)
        auth = request.headers.get("Authorization")
        return _response(await reply(endpoints, form, auth))

    return handler


def _next_login_redirect(login_url: str) -> LoginRedirect:
    """Default: redirect to `login_url`, with a `next` back to this request."""

    def redirect(request: Request, params: dict[str, typing.Any]) -> Response:
        # From the parameters, not the query: a POSTed request has none.
        return RedirectResponse(
            login_url_with_next(login_url, request.url.path, urlencode(params)),
            status_code=302,
        )

    return redirect


type Answer = typing.Callable[
    [Request, dict[str, typing.Any]], typing.Awaitable[Response]
]


def _authorization_answer(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: SubjectGetter | None,
    login_redirect: LoginRedirect,
    consent_template_func: typing.Callable[[Request, typing.Any], Response] | None,
    transaction: Transaction,
) -> Answer:
    """The answer to an authorization request, GET or POST."""

    async def answer(request: Request, payload: dict[str, typing.Any]) -> Response:
        subject = await current_subject(get_current_subject, request)
        response = await in_transaction(
            transaction,
            lambda: authorization_endpoint.handle_authorization_request(
                payload,
                subject,
                auth_time=signed_in_at(getattr(request.state, "neozen_session", None)),
            ),
        )
        outcome = authorize_outcome(response)
        if isinstance(outcome, LoginNeeded):
            return login_redirect(request, outcome.params)
        if isinstance(outcome, ConsentNeeded):
            if consent_template_func:
                page = consent_template_func(request, outcome.data)
                page.headers.update(CONSENT_PAGE_HEADERS)
                return page
            return _response(consent_page_missing(outcome.data))
        if isinstance(outcome, str):
            return RedirectResponse(outcome, status_code=302)
        return _response(outcome)

    return answer


def _create_authorize_handler(answer: Answer) -> typing.Callable:
    """Create the authorization endpoint GET handler."""

    async def authorize_handler(request: Request) -> Response:
        """OAuth 2.1 Authorization Endpoint."""
        payload = one_value_each(request.query_params.multi_items())
        if isinstance(payload, HttpReply):
            return _response(payload)
        return await answer(request, payload)

    return authorize_handler


def _create_authorize_consent_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: SubjectGetter | None,
    transaction: Transaction,
    answer: Answer,
) -> typing.Callable:
    """Create the authorization POST handler: a request, or the consent form."""

    async def authorize_consent_handler(request: Request) -> Response:
        """Handle consent form submission (CSRF-checked by its consent_token)."""
        form = one_value_each((await request.form()).multi_items())
        if isinstance(form, HttpReply):
            return _response(form)
        if CONSENT_TOKEN not in form:  # an authorization request, POSTed
            return await answer(request, form)
        subject = await current_subject(get_current_subject, request)
        if not subject:
            return _response(NOT_SIGNED_IN)
        response = await in_transaction(
            transaction,
            lambda: authorization_endpoint.handle_consent(
                form,
                subject,
                auth_time=signed_in_at(getattr(request.state, "neozen_session", None)),
            ),
        )
        match authorize_outcome(response):
            case str(url):
                return RedirectResponse(url, status_code=302)
            case HttpReply() as reply:
                return _response(reply)
            case _:  # handle_consent neither asks to sign in nor for consent
                return _response(NOT_SIGNED_IN)

    return authorize_consent_handler


def create_oauth_routes[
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
    introspectors: Collection[str] = (),
) -> list[Route]:
    """Create Starlette routes for OAuth 2.1 server endpoints.

    Args:
        client_service: Service for client management.
        token_service: Service for token operations.
        authorization_endpoint: Optional authorization endpoint.
        transaction: Wraps each request's work in a database transaction.
            `neozen.storage.sqlalchemy.request_transaction` provides it for
            SQLAlchemy; a backend that commits on its own passes
            `contextlib.nullcontext`.
        id_token_generator: When set, the token endpoint returns an
            `id_token` for requests with the `openid` scope.
        claims_provider: Claims for the ID token.
        introspectors: The clients that may introspect any client's tokens
            (resource servers); another client sees only its own.
        get_current_subject: Function to get current subject from request.
        login_url: URL to redirect unauthenticated users (used by the
            default `login_redirect`).
        login_redirect: `(request, authorization_params) -> Response`,
            called when nobody is signed in. The default redirects to
            `login_url` with a `next` back to the authorization request.
        consent_template_func: Function to render consent page.

    Returns:
        List of Starlette Route objects.
    """
    endpoints = oauth_endpoints(
        client_service,
        token_service,
        transaction,
        id_token_generator=id_token_generator,
        claims_provider=claims_provider,
        introspectors=introspectors,
    )
    routes = [
        Route("/token", _form_handler(token_reply, endpoints), methods=["POST"]),
        Route(
            "/introspect",
            _form_handler(introspection_reply, endpoints),
            methods=["POST"],
        ),
        Route("/revoke", _form_handler(revocation_reply, endpoints), methods=["POST"]),
    ]

    # Add authorization routes if provided
    if authorization_endpoint:
        answer = _authorization_answer(
            authorization_endpoint,
            get_current_subject,
            login_redirect or _next_login_redirect(login_url),
            consent_template_func,
            transaction,
        )
        routes.extend([
            Route("/authorize", _create_authorize_handler(answer), methods=["GET"]),
            Route(
                "/authorize",
                _create_authorize_consent_handler(
                    authorization_endpoint, get_current_subject, transaction, answer
                ),
                methods=["POST"],
            ),
        ])

    return routes


def create_oidc_routes(discovery: DiscoveryEndpoint, jwks: JWKSEndpoint) -> list[Route]:
    """Serve the OIDC discovery document and the JWKS under ``/.well-known``.

    Resource servers verify ID tokens and JWT access tokens against the
    JWKS, so mount this wherever the token endpoint is mounted.
    """

    async def discovery_handler(request: Request) -> Response:
        return JSONResponse(await discovery())

    async def jwks_handler(request: Request) -> Response:
        return JSONResponse(await jwks())

    return [
        Route("/.well-known/openid-configuration", discovery_handler, methods=["GET"]),
        Route("/.well-known/jwks.json", jwks_handler, methods=["GET"]),
    ]


__all__ = [
    "LoginRedirect",
    "create_oauth_routes",
    "create_oidc_routes",
    "parse_basic_auth",
]
