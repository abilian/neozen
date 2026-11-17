"""Flask OAuth 2.1 Server Blueprint.

Provides OAuth 2.1 server endpoints for Flask applications.

Example:
    from flask import Flask
    from neozen.ext.flask.oauth import create_oauth_blueprint

    app = Flask(__name__)

    oauth = create_oauth_blueprint(
        client_service=client_service,
        token_service=token_service,
        authorization_endpoint=auth_endpoint,
        transaction=request_transaction(sessions),
    )
    app.register_blueprint(oauth, url_prefix="/oauth")
"""

from __future__ import annotations

import inspect
import typing

from flask import (
    Blueprint,
    Response,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
)
from flask.sansio.blueprints import BlueprintSetupState
from werkzeug.wrappers import Response as WerkzeugResponse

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
from neozen.core.sync import run_sync
from neozen.web.auth.redirects import login_url_with_next
from neozen.web.oauth import (
    AuthorizationEndpoint,
    IntrospectionEndpoint,
    RevocationEndpoint,
    TokenEndpoint,
    parse_basic_auth,
)
from neozen.web.oauth.http import (
    CONSENT_PAGE_HEADERS,
    NOT_SIGNED_IN,
    ConsentNeeded,
    HttpReply,
    LoginNeeded,
    Transaction,
    authorize_outcome,
    consent_page_missing,
    in_transaction,
    introspection_reply,
    revocation_reply,
    token_reply,
)
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint

# Flask route return type - includes all valid Flask return types
ResponseValue = (
    Response | WerkzeugResponse | tuple[Response, int] | tuple[str, int] | str
)


def _response(reply: HttpReply) -> Response:
    response = jsonify(reply.body) if reply.body is not None else Response()
    response.status_code = reply.status
    response.headers.update(reply.headers)
    return response


def _create_token_handler(
    token_ep: TokenEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the token endpoint handler."""

    def token() -> ResponseValue:
        """OAuth 2.1 Token Endpoint."""
        auth = request.headers.get("Authorization")
        return _response(
            run_sync(
                in_transaction(transaction, token_reply(token_ep, request.form, auth))
            )
        )

    return token


def _create_introspect_handler(
    introspection_ep: IntrospectionEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the introspection endpoint handler."""

    def introspect() -> ResponseValue:
        """OAuth 2.1 Token Introspection Endpoint (RFC 7662)."""
        auth = request.headers.get("Authorization")
        return _response(
            run_sync(
                in_transaction(
                    transaction,
                    introspection_reply(introspection_ep, request.form, auth),
                )
            )
        )

    return introspect


def _signed_in(
    get_current_subject: typing.Callable[[], typing.Any] | None,
) -> typing.Any:
    """The app's signed-in subject, from a sync or async getter.

    The getter runs here, in the request's thread, where Flask's request
    context is; only the coroutine an async getter returns goes to
    NeoZen's loop.
    """
    if get_current_subject is None:
        return None
    subject = get_current_subject()
    subject = run_sync(subject) if inspect.iscoroutine(subject) else subject
    # `current_user` is a proxy, never None: an anonymous one is falsy.
    return subject or None


def _create_revoke_handler(
    revocation_ep: RevocationEndpoint, transaction: Transaction
) -> typing.Callable:
    """Create the revocation endpoint handler."""

    def revoke() -> ResponseValue:
        """OAuth 2.1 Token Revocation Endpoint (RFC 7009)."""
        auth = request.headers.get("Authorization")
        return _response(
            run_sync(
                in_transaction(
                    transaction, revocation_reply(revocation_ep, request.form, auth)
                )
            )
        )

    return revoke


def _create_authorize_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: typing.Callable[[], typing.Any] | None,
    login_url: str,
    consent_template: str | None,
    transaction: Transaction,
) -> typing.Callable:
    """Create the authorization endpoint GET handler."""

    def authorize() -> ResponseValue:
        """OAuth 2.1 Authorization Endpoint."""
        payload = dict(request.args)
        subject = _signed_in(get_current_subject)
        response = run_sync(
            in_transaction(
                transaction,
                authorization_endpoint.handle_authorization_request(payload, subject),
            )
        )
        outcome = authorize_outcome(response)
        if isinstance(outcome, LoginNeeded):
            query = request.query_string.decode()
            return redirect(login_url_with_next(login_url, request.path, query))
        if isinstance(outcome, ConsentNeeded):
            if consent_template is None:
                return _response(consent_page_missing(outcome.data))
            page = make_response(
                render_template(consent_template, consent_data=outcome.data)
            )
            page.headers.update(CONSENT_PAGE_HEADERS)
            return page
        if isinstance(outcome, str):
            return redirect(outcome)
        return _response(outcome)

    return authorize


def _create_authorize_consent_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: typing.Callable[[], typing.Any] | None,
    transaction: Transaction,
) -> typing.Callable:
    """Create the authorization consent POST handler."""

    def authorize_consent() -> ResponseValue:
        """Handle consent form submission (CSRF-checked by its consent_token)."""
        subject = _signed_in(get_current_subject)
        if not subject:
            return _response(NOT_SIGNED_IN)
        response = run_sync(
            in_transaction(
                transaction,
                authorization_endpoint.handle_consent(dict(request.form), subject),
            )
        )
        match authorize_outcome(response):
            case str(url):
                return redirect(url)
            case HttpReply() as reply:
                return _response(reply)
            case _:  # handle_consent neither asks to sign in nor for consent
                return _response(NOT_SIGNED_IN)

    return authorize_consent


def create_oauth_blueprint[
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
    get_current_subject: typing.Callable[[], typing.Any] | None = None,
    login_url: str = "/login",
    consent_template: str | None = None,
    id_token_generator: IDTokenGenerator | None = None,
    claims_provider: ClaimsProvider | None = None,
) -> Blueprint:
    """Create a Flask Blueprint with OAuth 2.1 server endpoints.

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
        get_current_subject: Function to get the current authenticated subject.
        login_url: URL to redirect unauthenticated users.
        consent_template: Template for the consent page. Without one, the
            consent data is returned as JSON with a 403.

    Returns:
        Flask Blueprint with OAuth endpoints.
    """
    bp = Blueprint("oauth", __name__)

    def exempt_from_csrf(state: BlueprintSetupState) -> None:
        """API clients can't send a Flask-WTF token.

        The consent form is protected by its own `consent_token`. Set up
        `CSRFProtect` before registering this blueprint, or call
        `csrf.exempt(blueprint)` yourself.
        """
        if csrf := state.app.extensions.get("csrf"):
            csrf.exempt(bp)

    bp.record_once(exempt_from_csrf)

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

    # Register core endpoints
    bp.route("/token", methods=["POST"])(_create_token_handler(token_ep, transaction))
    bp.route("/introspect", methods=["POST"])(
        _create_introspect_handler(introspection_ep, transaction)
    )
    bp.route("/revoke", methods=["POST"])(
        _create_revoke_handler(revocation_ep, transaction)
    )

    # Register authorization endpoints if provided
    if authorization_endpoint:
        bp.route("/authorize", methods=["GET"])(
            _create_authorize_handler(
                authorization_endpoint,
                get_current_subject,
                login_url,
                consent_template,
                transaction,
            )
        )
        bp.route("/authorize", methods=["POST"])(
            _create_authorize_consent_handler(
                authorization_endpoint, get_current_subject, transaction
            )
        )

    return bp


def create_oidc_blueprint(
    discovery: DiscoveryEndpoint, jwks: JWKSEndpoint
) -> Blueprint:
    """Serve the OIDC discovery document and the JWKS under ``/.well-known``.

    Resource servers verify ID tokens and JWT access tokens against the
    JWKS, so mount this wherever the token endpoint is mounted.
    """
    bp = Blueprint("oidc", __name__, url_prefix="/.well-known")

    @bp.get("/openid-configuration")
    def openid_configuration() -> ResponseValue:
        return jsonify(run_sync(discovery()))

    @bp.get("/jwks.json")
    def jwks_json() -> ResponseValue:
        return jsonify(run_sync(jwks()))

    return bp


__all__ = [
    "create_oauth_blueprint",
    "create_oidc_blueprint",
    "parse_basic_auth",
]
