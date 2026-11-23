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
from collections.abc import Collection
from urllib.parse import urlencode

from flask import (
    Blueprint,
    Response,
    g,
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
    in_transaction,
    introspection_reply,
    oauth_endpoints,
    one_value_each,
    revocation_reply,
    signed_in_at,
    token_reply,
)
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint

# Flask route return type - includes all valid Flask return types
ResponseValue = (
    Response | WerkzeugResponse | tuple[Response, int] | tuple[str, int] | str
)

# Where to send a visitor who isn't signed in, given the authorization
# params; the request is Flask's `request`.
type LoginRedirect = typing.Callable[[dict[str, typing.Any]], ResponseValue]


def _response(reply: HttpReply) -> Response:
    response = jsonify(reply.body) if reply.body is not None else Response()
    response.status_code = reply.status
    response.headers.update(reply.headers)
    return response


def _form_handler(reply: FormReply, endpoints: OAuthEndpoints) -> typing.Callable:
    """A token, introspection or revocation view: the form, then `reply`."""

    def view() -> ResponseValue:
        form = one_value_each(request.form.items(multi=True))
        if isinstance(form, HttpReply):
            return _response(form)
        auth = request.headers.get("Authorization")
        return _response(run_sync(reply(endpoints, form, auth)))

    return view


def _next_login_redirect(login_url: str) -> LoginRedirect:
    """Default: redirect to `login_url`, with a `next` back to this request."""

    def to_login(params: dict[str, typing.Any]) -> ResponseValue:
        # From the parameters, not the query: a POSTed request has none.
        path = request.script_root + request.path  # the mount too
        return redirect(login_url_with_next(login_url, path, urlencode(params)))

    return to_login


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


type Answer = typing.Callable[[dict[str, typing.Any]], ResponseValue]


def _authorization_answer(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: typing.Callable[[], typing.Any] | None,
    login_redirect: LoginRedirect,
    consent_template: str | None,
    transaction: Transaction,
) -> Answer:
    """The answer to an authorization request, GET or POST."""

    def answer(payload: dict[str, typing.Any]) -> ResponseValue:
        subject = _signed_in(get_current_subject)
        response = run_sync(
            in_transaction(
                transaction,
                lambda: authorization_endpoint.handle_authorization_request(
                    payload, subject, auth_time=signed_in_at(g.get("_neozen_session"))
                ),
            )
        )
        outcome = authorize_outcome(response)
        if isinstance(outcome, LoginNeeded):
            return login_redirect(outcome.params)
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

    return answer


def _create_authorize_handler(answer: Answer) -> typing.Callable:
    """Create the authorization endpoint GET handler."""

    def authorize() -> ResponseValue:
        """OAuth 2.1 Authorization Endpoint."""
        payload = one_value_each(request.args.items(multi=True))
        if isinstance(payload, HttpReply):
            return _response(payload)
        return answer(payload)

    return authorize


def _create_authorize_consent_handler(
    authorization_endpoint: AuthorizationEndpoint,
    get_current_subject: typing.Callable[[], typing.Any] | None,
    transaction: Transaction,
    answer: Answer,
) -> typing.Callable:
    """Create the authorization POST handler: a request, or the consent form."""

    def authorize_consent() -> ResponseValue:
        """Handle consent form submission (CSRF-checked by its consent_token)."""
        form = one_value_each(request.form.items(multi=True))
        if isinstance(form, HttpReply):
            return _response(form)
        if CONSENT_TOKEN not in form:  # an authorization request, POSTed
            return answer(form)
        subject = _signed_in(get_current_subject)
        if not subject:
            return _response(NOT_SIGNED_IN)
        response = run_sync(
            in_transaction(
                transaction,
                lambda: authorization_endpoint.handle_consent(
                    form, subject, auth_time=signed_in_at(g.get("_neozen_session"))
                ),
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
    login_redirect: LoginRedirect | None = None,
    consent_template: str | None = None,
    id_token_generator: IDTokenGenerator | None = None,
    claims_provider: ClaimsProvider | None = None,
    introspectors: Collection[str] = (),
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
        introspectors: The clients that may introspect any client's tokens
            (resource servers); another client sees only its own.
        get_current_subject: Function to get the current authenticated subject.
        login_url: URL to redirect unauthenticated users (used by the
            default `login_redirect`).
        login_redirect: `(authorization_params) -> response`, called in
            the request when nobody is signed in. The default redirects to
            `login_url` with a `next` back to the authorization request.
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

    endpoints = oauth_endpoints(
        client_service,
        token_service,
        transaction,
        id_token_generator=id_token_generator,
        claims_provider=claims_provider,
        introspectors=introspectors,
    )
    for name, path, reply in [
        ("token", "/token", token_reply),
        ("introspect", "/introspect", introspection_reply),
        ("revoke", "/revoke", revocation_reply),
    ]:
        bp.add_url_rule(path, name, _form_handler(reply, endpoints), methods=["POST"])

    # Register authorization endpoints if provided
    if authorization_endpoint:
        answer = _authorization_answer(
            authorization_endpoint,
            get_current_subject,
            login_redirect or _next_login_redirect(login_url),
            consent_template,
            transaction,
        )
        bp.route("/authorize", methods=["GET"])(_create_authorize_handler(answer))
        bp.route("/authorize", methods=["POST"])(
            _create_authorize_consent_handler(
                authorization_endpoint, get_current_subject, transaction, answer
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
    "LoginRedirect",
    "create_oauth_blueprint",
    "create_oidc_blueprint",
    "parse_basic_auth",
]
