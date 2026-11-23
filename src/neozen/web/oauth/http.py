"""The OAuth endpoints, from request to reply, for every framework adapter.

Token, introspection and revocation take the request's form and
``Authorization`` header and return an `HttpReply`, each in its own
transaction. The authorization endpoint's answer becomes an
`AuthorizeOutcome`. The framework adapters only read the request and turn
these into their own response types.
"""

from __future__ import annotations

import dataclasses
import inspect
import typing
from collections.abc import Callable, Collection
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import datetime

from neozen.core.oauth.exceptions import TokenError, TokenInvalidClientError
from neozen.web.auth.responses import unauthorized_body
from neozen.web.oauth.introspection_endpoint import IntrospectionEndpoint
from neozen.web.oauth.revocation_endpoint import RevocationEndpoint
from neozen.web.oauth.token_endpoint import TokenEndpoint
from neozen.web.oauth.utils import (
    NO_STORE_HEADERS,
    parse_basic_auth,
    token_error_headers,
    token_error_status,
)

if typing.TYPE_CHECKING:
    from collections.abc import Awaitable, Coroutine, Iterable, Mapping

    from neozen.core.oauth.client_service import OAuthClientService
    from neozen.core.oauth.services import OAuthTokenService
    from neozen.core.oidc.claims import ClaimsProvider
    from neozen.core.oidc.id_token import IDTokenGenerator
    from neozen.web.oauth.authorization_endpoint import (
        AuthorizationResponse,
        ConsentData,
    )


# One database transaction, around one request's work. It commits when the
# work returns: an OAuth error is a reply, not an exception, and what led to
# it must be kept (a replayed refresh token revokes the tokens that descend
# from it). Any other exception rolls back.
# Imported at run time: a route's dependencies are resolved then.
type Transaction = Callable[[], AbstractAsyncContextManager[typing.Any]]


async def in_transaction[T](
    transaction: Transaction, work: Callable[[], Awaitable[T]]
) -> T:
    """Run a request's work in its own transaction.

    `work` is called inside it, so nothing is left unawaited when the
    transaction fails to start.
    """
    async with transaction():
        return await work()


@dataclass(frozen=True)
class OAuthEndpoints:
    """The token, introspection and revocation endpoints, and their transaction."""

    token: TokenEndpoint
    introspection: IntrospectionEndpoint
    revocation: RevocationEndpoint
    transaction: Transaction


def oauth_endpoints(
    client_service: OAuthClientService[typing.Any],
    token_service: OAuthTokenService[typing.Any, typing.Any, typing.Any, typing.Any],
    transaction: Transaction,
    *,
    id_token_generator: IDTokenGenerator | None = None,
    claims_provider: ClaimsProvider | None = None,
    introspectors: Collection[str] = (),
) -> OAuthEndpoints:
    """The endpoints every adapter serves, from the app's services."""
    return OAuthEndpoints(
        token=TokenEndpoint(
            token_service,
            client_service,
            id_token_generator=id_token_generator,
            claims_provider=claims_provider,
        ),
        introspection=IntrospectionEndpoint(
            client_service=client_service,
            token_service=token_service,
            introspectors=introspectors,
        ),
        revocation=RevocationEndpoint(
            client_service=client_service, token_service=token_service
        ),
        transaction=transaction,
    )


@dataclass(frozen=True)
class HttpReply:
    """Status, JSON body (None for an empty body) and headers."""

    status: int
    body: dict[str, typing.Any] | None
    headers: dict[str, str] = field(default_factory=dict)


def client_credentials(
    authorization: str | None, form: Mapping[str, typing.Any]
) -> tuple[str | None, str | None]:
    """Client ID and secret, from Basic auth or else from the form.

    Raises:
        TokenInvalidClientError: Both are used (RFC 6749 §2.3).
    """
    client_id, client_secret = parse_basic_auth(authorization)
    if client_id and "client_secret" in form:
        msg = (
            "Use one client authentication method: "
            "HTTP Basic or client_secret in the body, not both."
        )
        raise TokenInvalidClientError(msg)
    if client_id:
        return client_id, client_secret
    return _text(form.get("client_id")), _text(form.get("client_secret"))


def one_value_each(
    pairs: Iterable[tuple[str, typing.Any]],
) -> dict[str, typing.Any] | HttpReply:
    """The request's parameters, or `invalid_request` if one repeats.

    RFC 6749 §3.1 and §3.2: a parameter must not be sent more than once.
    The frameworks would otherwise keep the first or the last, each its own.
    """
    fields: dict[str, typing.Any] = {}
    for name, value in pairs:
        if name in fields:
            return HttpReply(
                400,
                {
                    "error": "invalid_request",
                    "error_description": f"{name} is given more than once.",
                },
                NO_STORE_HEADERS,
            )
        fields[name] = value
    return fields


def _text(value: typing.Any) -> str | None:
    """A form value, if it is one: a multipart field can be an uploaded file."""
    return value if isinstance(value, str) else None


def _fields(form: Mapping[str, typing.Any]) -> dict[str, str]:
    return {name: value for name, value in form.items() if isinstance(value, str)}


def _error_reply(e: TokenError) -> HttpReply:
    return HttpReply(
        status=token_error_status(e.error),
        body={"error": e.error, "error_description": e.error_description},
        headers=token_error_headers(e.error),
    )


# What a token, introspection or revocation request gets: a reply to the
# request's form and Authorization header.
type FormReply = Callable[
    [OAuthEndpoints, Mapping[str, typing.Any], str | None],
    Coroutine[typing.Any, typing.Any, HttpReply],
]


async def _answer(
    endpoint: TokenEndpoint | IntrospectionEndpoint,
    form: Mapping[str, typing.Any],
    authorization: str | None,
) -> HttpReply:
    """The endpoint's JSON response, or its error; never cached.

    Called inside the request's transaction: an OAuth error is a reply, so
    what led to it commits (see `Transaction`).
    """
    try:
        client_id, client_secret = client_credentials(authorization, form)
        response = await endpoint(
            _fields(form), client_id=client_id, client_secret=client_secret
        )
    except TokenError as e:
        return _error_reply(e)
    return HttpReply(200, response.to_dict(), NO_STORE_HEADERS)


async def token_reply(
    endpoints: OAuthEndpoints,
    form: Mapping[str, typing.Any],
    authorization: str | None,
) -> HttpReply:
    """Token endpoint (RFC 6749 §3.2); responses are never cached."""
    return await in_transaction(
        endpoints.transaction, lambda: _answer(endpoints.token, form, authorization)
    )


async def introspection_reply(
    endpoints: OAuthEndpoints,
    form: Mapping[str, typing.Any],
    authorization: str | None,
) -> HttpReply:
    """Introspection endpoint (RFC 7662)."""
    return await in_transaction(
        endpoints.transaction,
        lambda: _answer(endpoints.introspection, form, authorization),
    )


async def revocation_reply(
    endpoints: OAuthEndpoints,
    form: Mapping[str, typing.Any],
    authorization: str | None,
) -> HttpReply:
    """Revocation endpoint (RFC 7009): an empty 200 unless the request fails."""

    async def revoke() -> HttpReply:
        try:
            client_id, client_secret = client_credentials(authorization, form)
            await endpoints.revocation(
                _fields(form), client_id=client_id, client_secret=client_secret
            )
        except TokenError as e:
            return _error_reply(e)
        return HttpReply(200, None)

    return await in_transaction(endpoints.transaction, revoke)


@dataclass(frozen=True)
class LoginNeeded:
    """Send the visitor to sign in, then back with ``params``."""

    params: dict[str, typing.Any]


@dataclass(frozen=True)
class ConsentNeeded:
    """Show the consent page for ``data``."""

    data: ConsentData


# A redirect URL, or one of the two pages, or an error to show.
type AuthorizeOutcome = str | LoginNeeded | ConsentNeeded | HttpReply


def authorize_outcome(response: AuthorizationResponse) -> AuthorizeOutcome:
    """What an adapter does with the authorization endpoint's answer."""
    if response.requires_login:
        return LoginNeeded(response.login_params)
    if response.requires_consent and response.consent_data is not None:
        return ConsentNeeded(response.consent_data)
    if url := response.get_redirect_url():
        return url
    # An error the client can't be told about: its redirect URI is unknown.
    return HttpReply(
        400,
        {
            "error": response.error or "invalid_request",
            "error_description": response.error_description,
        },
    )


def consent_page_missing(data: ConsentData) -> HttpReply:
    """The answer when the app has no consent page: the data, as JSON."""
    return HttpReply(
        403, {"error": "consent_required", "consent_data": dataclasses.asdict(data)}
    )


async def current_subject(
    get_current_subject: Callable[..., typing.Any] | None, *args: typing.Any
) -> typing.Any:
    """The app's signed-in subject; its getter may be sync or async."""
    if get_current_subject is None:
        return None
    subject = get_current_subject(*args)
    if inspect.isawaitable(subject):
        subject = await subject
    # Anything falsy is nobody, as Flask's adapter reads it: an anonymous
    # user object must not reach the endpoint as a subject.
    return subject or None


NOT_SIGNED_IN = HttpReply(401, unauthorized_body())


def signed_in_at(session: typing.Any) -> datetime | None:
    """When the request's NeoZen session signed in, if it has one.

    A sign-in starts a new session (`login_user`), so its creation is the
    sign-in: the authorization endpoint's `auth_time`.
    """
    return None if session is None else session.created_at


# The field that makes a POST to the authorization endpoint a consent form;
# without it, the POST is an authorization request (OIDC Core §3.1.2.1).
CONSENT_TOKEN = "consent_token"

# The page carries a token that grants access (RFC 9700 §4.16: no clickjacking).
CONSENT_PAGE_HEADERS = {
    **NO_STORE_HEADERS,
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
}


__all__ = [
    "CONSENT_PAGE_HEADERS",
    "CONSENT_TOKEN",
    "NOT_SIGNED_IN",
    "AuthorizeOutcome",
    "ConsentNeeded",
    "FormReply",
    "HttpReply",
    "LoginNeeded",
    "OAuthEndpoints",
    "Transaction",
    "authorize_outcome",
    "client_credentials",
    "consent_page_missing",
    "current_subject",
    "in_transaction",
    "introspection_reply",
    "oauth_endpoints",
    "one_value_each",
    "revocation_reply",
    "signed_in_at",
    "token_reply",
]
