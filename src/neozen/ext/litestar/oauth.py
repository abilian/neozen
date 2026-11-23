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
from collections.abc import Collection
from urllib.parse import urlencode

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


def _json_response(content: dict, status_code: int = 200) -> Response:
    """Create a JSON response."""
    return Response(
        content=content, status_code=status_code, media_type="application/json"
    )


def _response(reply: HttpReply) -> Response:
    if reply.body is None:  # empty, as on the other adapters, not "null"
        return Response(content=b"", status_code=reply.status, headers=reply.headers)
    response = _json_response(reply.body, reply.status)
    response.headers.update(reply.headers)
    return response


def _form_handler(
    path: str, reply: FormReply, endpoints: OAuthEndpoints
) -> typing.Callable:
    """A token, introspection or revocation handler: the form, then `reply`."""

    @post(path, exclude_from_csrf=True)
    async def handler(request: Request) -> Response:
        form = one_value_each((await request.form()).multi_items())
        if isinstance(form, HttpReply):
            return _response(form)
        auth = request.headers.get("Authorization")
        return _response(await reply(endpoints, form, auth))

    return handler


LoginRedirect = typing.Callable[[Request, dict[str, typing.Any]], Response]


def _next_login_redirect(login_url: str) -> LoginRedirect:
    """Default: redirect to `login_url`, with a `next` back to this request."""

    def redirect(request: Request, params: dict[str, typing.Any]) -> Response:
        # From the parameters, not the query: a POSTed request has none.
        return Redirect(
            path=login_url_with_next(login_url, request.url.path, urlencode(params))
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
                auth_time=signed_in_at(
                    request.scope.get("state", {}).get("neozen_session")
                ),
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
            return Redirect(path=outcome)
        return _response(outcome)

    return answer


def _create_authorize_handler(answer: Answer) -> typing.Callable:
    """Create the authorization endpoint GET handler."""

    @get("/authorize")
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

    @post("/authorize", status_code=200, exclude_from_csrf=True)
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
                auth_time=signed_in_at(
                    request.scope.get("state", {}).get("neozen_session")
                ),
            ),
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
    introspectors: Collection[str] = (),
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
            called when nobody is signed in. The default redirects to
            `login_url` with a `next` back to the authorization request.
        consent_template_func: Function to render consent page.
        id_token_generator: When set, the token endpoint returns an
            `id_token` for requests with the `openid` scope.
        claims_provider: Claims for the ID token (scope-filtered standard
            claims plus the provider's `extra` claims).
        introspectors: The clients that may introspect any client's tokens
            (resource servers); another client sees only its own.
        path: Router path prefix.

    Returns:
        Litestar Router with OAuth endpoints.
    """
    endpoints = oauth_endpoints(
        client_service,
        token_service,
        transaction,
        id_token_generator=id_token_generator,
        claims_provider=claims_provider,
        introspectors=introspectors,
    )
    route_handlers: list[typing.Any] = [
        _form_handler("/token", token_reply, endpoints),
        _form_handler("/introspect", introspection_reply, endpoints),
        _form_handler("/revoke", revocation_reply, endpoints),
    ]

    # Add authorization handlers if provided
    if authorization_endpoint:
        answer = _authorization_answer(
            authorization_endpoint,
            get_current_subject,
            login_redirect or _next_login_redirect(login_url),
            consent_template_func,
            transaction,
        )
        route_handlers.extend([
            _create_authorize_handler(answer),
            _create_authorize_consent_handler(
                authorization_endpoint, get_current_subject, transaction, answer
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
