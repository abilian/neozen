"""OAuth 2.1 authorization endpoint HTTP adapter for NeoZen.

This module provides the HTTP adapter for the OAuth authorization endpoint.
It handles request parsing, response formatting, and delegates to
the core services for business logic.
"""

from __future__ import annotations

import dataclasses
import hmac
import json
import re
import typing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from pydantic import BaseModel, ValidationError, model_validator

from neozen.core.crypto import generate_token_hash_pair
from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.exceptions import (
    ClientInactiveError,
    ClientNotFoundError,
    InvalidGrantTypeError,
    InvalidRedirectUriError,
    InvalidScopeError,
)
from neozen.core.oauth.models import (
    OAuthAuthorizationCodeModel,
    OAuthClientModel,
    OAuthGrantModel,
)
from neozen.core.oauth.types import CodeChallengeMethod
from neozen.core.repository import DoesNotExist, RepositoryProtocol
from neozen.core.subject import SubjectLike
from neozen.core.utils import ensure_utc
from neozen.web.oauth.utils import invalid_parameter

# =============================================================================
# Request Models
# =============================================================================


class AuthorizationRequest(BaseModel):
    """Request model for authorization endpoint."""

    response_type: str
    client_id: str
    # Compared as is with the registered URIs (RFC 6749 §3.1.2.3): never
    # normalized, so no URL type.
    redirect_uri: str | None = None
    scope: str | None = None
    state: str | None = None
    # Checked once the client is known, so a bad value is sent back to it
    # (RFC 6749 §4.1.2.1) instead of ending on an error page.
    code_challenge: str | None = None
    code_challenge_method: str = "S256"
    nonce: str | None = None  # OIDC Core §3.1.2.1
    # OIDC Core §3.1.2.1. "login" and max_age need the time the subject
    # signed in: without it, they are refused, not ignored. max_age is
    # checked once the client is known, as code_challenge is.
    prompt: str | None = None
    max_age: str | None = None
    # NeoZen's own: the mark a sign-in asked by prompt=login or max_age
    # comes back with (`_login_mark`).
    login_after: str | None = None
    # Request objects (OIDC Core §6) aren't supported: refused, since the
    # parameters inside them (state, nonce) would be dropped unseen.
    request: str | None = None
    request_uri: str | None = None

    @model_validator(mode="before")
    @staticmethod
    def _empty_fields_are_absent(data: typing.Any) -> typing.Any:
        """HTML forms send an empty hidden field as ``""``.

        The consent form echoes every field, so an absent one comes back
        empty: read as given, the consent token, signed over the request,
        no longer matched (a request without a nonce, state or scope).
        """
        if isinstance(data, dict):
            return {key: value for key, value in data.items() if value != ""}
        return data


class ConsentRequest(AuthorizationRequest):
    """Consent submission: the original request echoed back, plus the answer.

    Parsing it applies every check the authorization request had, so a
    tampered form cannot change redirect_uri, scope or the PKCE method.
    """

    response_type: str = "code"
    approved: bool
    consent_token: str = ""  # checked after the request itself


# =============================================================================
# Response Models
# =============================================================================


@dataclass(frozen=True)
class AuthorizationResponse:
    """Response from authorization endpoint."""

    # For redirects
    redirect_uri: str | None = None
    code: str | None = None
    state: str | None = None

    # For errors
    error: str | None = None
    error_description: str | None = None

    # For intermediate states
    requires_login: bool = False
    # With requires_login: the parameters to come back with once signed in.
    login_params: dict[str, typing.Any] = dataclasses.field(default_factory=dict)
    requires_consent: bool = False
    consent_data: ConsentData | None = None

    def get_redirect_url(self) -> str | None:
        """Build the redirect URL with query parameters."""
        if not self.redirect_uri:
            return None

        params: dict[str, str] = {}
        if self.code:
            params["code"] = self.code
        if self.state:
            params["state"] = self.state
        if self.error:
            params["error"] = self.error
        if self.error_description:
            params["error_description"] = self.error_description

        if params:
            separator = "&" if "?" in self.redirect_uri else "?"
            return f"{self.redirect_uri}{separator}{urlencode(params)}"
        return self.redirect_uri


@dataclass(frozen=True)
class ConsentData:
    """Data needed to render consent page."""

    client_id: str
    client_name: str
    scope: str | None
    redirect_uri: str | None
    state: str | None
    code_challenge: str | None
    code_challenge_method: CodeChallengeMethod | None
    nonce: str | None = None
    # Set when consent is required: the consent form must post it back.
    consent_token: str | None = None


# =============================================================================
# Authorization Endpoint
# =============================================================================


_DEFAULT_CODE_PREFIX = "nz_ac_"


# How long a consent page may stay open before its form is refused.
CONSENT_TOKEN_LIFETIME = timedelta(minutes=10)


# RFC 7636 §4.2: 43 to 128 unreserved characters.
# Twelve digits are good for thousands of years; more isn't an expiry.
_CONSENT_EXPIRY = re.compile(r"[0-9]{1,12}")
# A login mark's time, in milliseconds: in seconds, a sign-in earlier in
# the same second as the request would pass for one after it.
_MARK_TIME = re.compile(r"[0-9]{1,15}")
_MAX_AGE = re.compile(r"[0-9]{1,10}")
_CODE_CHALLENGE = re.compile(r"[A-Za-z0-9\-._~]{43,128}")


def _challenge_method(request: AuthorizationRequest) -> CodeChallengeMethod | None:
    """The PKCE method (checked by then), or None without a challenge."""
    if not request.code_challenge:
        return None
    return typing.cast("CodeChallengeMethod", request.code_challenge_method)


def _direct_error(description: str) -> AuthorizationResponse:
    """An error shown to the user, not redirected to the client."""
    return AuthorizationResponse(error="invalid_request", error_description=description)


def _scopes(scope: str | None) -> set[str]:
    return set((scope or "").split())


class AuthorizationEndpoint[
    OC: OAuthClientModel,
    OG: OAuthGrantModel,
    OAC: OAuthAuthorizationCodeModel,
]:
    """OAuth 2.1 authorization endpoint HTTP adapter.

    Handles:
    - Authorization request validation
    - Client validation (redirect URI, scope)
    - Consent flow management
    - Authorization code generation

    Example:
        client_service = OAuthClientService(...)
        endpoint = AuthorizationEndpoint(
            client_service=client_service,
            grant_repository=grant_repo,
            authorization_code_repository=auth_code_repo,
            code_hash_key="secret",
        )

        # Handle GET request
        response = await endpoint.handle_authorization_request(
            payload=request.query_params,
            subject=current_user,
        )

        # Handle consent
        response = await endpoint.handle_consent(
            payload=form_data,
            subject=current_user,
        )
    """

    def __init__(
        self,
        client_service: OAuthClientService[OC],
        grant_repository: RepositoryProtocol[OG],
        authorization_code_repository: RepositoryProtocol[OAC],
        code_hash_key: str,
        code_prefix: str = _DEFAULT_CODE_PREFIX,
        code_lifetime: timedelta = timedelta(minutes=10),
        *,
        require_pkce: bool = True,
    ) -> None:
        """Initialize the authorization endpoint.

        Args:
            client_service: Service for client management.
            grant_repository: Repository for OAuth grants.
            authorization_code_repository: Repository for authorization codes.
            code_hash_key: Key for hashing authorization codes: the token
                service's `token_hash_key`, which looks them up.
            code_prefix: Prefix for generated codes.
            code_lifetime: How long codes are valid.
            require_pkce: Require PKCE from confidential clients too, except
                those registered with `require_pkce` off. Public clients must
                always use it.
        """
        self.client_service = client_service
        self.grant_repository = grant_repository
        self.authorization_code_repository = authorization_code_repository
        self.code_hash_key = code_hash_key
        self.code_prefix = code_prefix
        self.code_lifetime = code_lifetime
        self.require_pkce = require_pkce

    async def handle_authorization_request(
        self,
        payload: dict[str, typing.Any],
        subject: SubjectLike | str | None,
        *,
        auth_time: datetime | None = None,
    ) -> AuthorizationResponse:
        """Handle an authorization request (typically GET /oauth/authorize).

        Args:
            payload: Request query parameters.
            subject: The authenticated subject (anything with an `id`, or the subject
                id as a string when the host application signs users in
                itself), or None if nobody is signed in.
            auth_time: When the subject signed in, if known: it goes in the
                ID token, and is needed to honor `prompt=login` and
                `max_age`, which are refused without it.

        Returns:
            Authorization response indicating next action.
        """
        # Parse and validate request
        try:
            request = AuthorizationRequest.model_validate(payload)
        except ValidationError as e:
            return AuthorizationResponse(
                error="invalid_request",
                error_description=invalid_parameter(e),
            )

        resolved = await self._validate_client_and_redirect(request)
        if isinstance(resolved, AuthorizationResponse):
            return resolved
        client, redirect_uri = resolved

        error = self._validate_request_params(client, request, redirect_uri)
        if error:
            return error

        # Build consent data for potential use
        consent_data = ConsentData(
            client_id=client.client_id,
            client_name=client.client_name,
            scope=request.scope,
            # As the client sent it, absent included: the form echoes it,
            # and the consent token is signed over the request as sent.
            redirect_uri=request.redirect_uri,
            state=request.state,
            code_challenge=request.code_challenge,
            code_challenge_method=_challenge_method(request),
            nonce=request.nonce,
        )

        prompts = set((request.prompt or "").split())
        silent = "none" in prompts
        if silent and len(prompts) > 1:
            return self._error_response(
                redirect_uri,
                request.state,
                "invalid_request",
                "prompt=none can't be combined with other values.",
            )
        refused = self._reauthentication(
            payload,
            request,
            prompts,
            redirect_uri,
            signed_in=subject is not None,
            auth_time=auth_time,
        )
        if refused is not None:
            if silent and refused.requires_login:
                return self._error_response(
                    redirect_uri, request.state, "login_required", "Sign-in needed."
                )
            return refused

        if subject is None:
            if silent:
                return self._error_response(
                    redirect_uri, request.state, "login_required", "Not signed in."
                )
            return AuthorizationResponse(
                requires_login=True, consent_data=consent_data, login_params=payload
            )

        response = await self._handle_grant_check(
            client,
            _subject_id(subject),
            redirect_uri,
            request,
            consent_data,
            auth_time=auth_time,
            force_consent="consent" in prompts,
        )
        if silent and response.requires_consent:
            return self._error_response(
                redirect_uri, request.state, "consent_required", "Consent needed."
            )
        return response

    def _reauthentication(
        self,
        payload: dict[str, typing.Any],
        request: AuthorizationRequest,
        prompts: set[str],
        redirect_uri: str,
        *,
        signed_in: bool,
        auth_time: datetime | None,
    ) -> AuthorizationResponse | None:
        """None if the sign-in is fresh enough; else the error, or to sign in.

        `prompt=login` wants a sign-in after the request, `max_age` one less
        than that many seconds old (OIDC Core §3.1.2.1). Either way the
        visitor is sent to sign in, and back with `login_after`, a mark
        signed over this request: a sign-in after the mark satisfies both,
        so coming back doesn't send them to sign in again, and the mark
        can't be moved to another request.
        """
        if "login" not in prompts and request.max_age is None:
            return None
        if request.max_age is not None and not _MAX_AGE.fullmatch(request.max_age):
            return self._error_response(
                redirect_uri, request.state, "invalid_request", "Bad max_age."
            )
        if signed_in and auth_time is None:
            # Not ignored: the client would take the old sign-in for a new one.
            return self._error_response(
                redirect_uri,
                request.state,
                "login_required",
                "Re-authentication on request is not supported.",
            )
        if auth_time is not None:
            signed_in_at = ensure_utc(auth_time)
            if self._signed_in_after_mark(request, signed_in_at):
                return None
            if "login" not in prompts and request.max_age is not None:
                age = datetime.now(UTC) - signed_in_at
                if age <= timedelta(seconds=int(request.max_age)):
                    return None
        mark = self._login_mark(request, int(datetime.now(UTC).timestamp() * 1000))
        return AuthorizationResponse(
            requires_login=True, login_params={**payload, "login_after": mark}
        )

    def _login_mark(self, request: AuthorizationRequest, issued: int) -> str:
        """``<issued>.<HMAC>`` over every request parameter; in milliseconds."""
        return f"{issued}.{self._request_mac('login', '', request, issued)}"

    def _signed_in_after_mark(
        self, request: AuthorizationRequest, signed_in_at: datetime
    ) -> bool:
        """Whether the request's mark is ours, recent, and the sign-in after it."""
        issued, _, _ = (request.login_after or "").partition(".")
        if not _MARK_TIME.fullmatch(issued):
            return False
        expected = self._login_mark(request, int(issued))
        if not hmac.compare_digest(
            (request.login_after or "").encode(), expected.encode()
        ):
            return False
        mark_time = datetime.fromtimestamp(int(issued) / 1000, UTC)
        fresh = datetime.now(UTC) - mark_time <= CONSENT_TOKEN_LIFETIME
        return fresh and signed_in_at >= mark_time

    async def _validate_client_and_redirect(
        self, request: AuthorizationRequest
    ) -> tuple[OC, str] | AuthorizationResponse:
        """The client and the redirect URI to answer on, or the error.

        Errors here are never redirected: the redirect URI isn't trusted yet.
        """
        try:
            client = await self.client_service.get_active_client(request.client_id)
        except ClientNotFoundError:
            return _direct_error("Unknown client_id.")
        except ClientInactiveError:
            return _direct_error("Client is inactive.")

        if request.redirect_uri is not None:
            try:
                self.client_service.validate_redirect_uri(client, request.redirect_uri)
            except InvalidRedirectUriError:
                return _direct_error("Invalid redirect_uri.")
            return client, request.redirect_uri

        # Optional only when exactly one URI is registered (RFC 6749 §3.1.2.3)
        uris = client.get_redirect_uris()
        if len(uris) != 1:
            return _direct_error("redirect_uri is required.")
        return client, uris[0]

    def _validate_request_params(
        self,
        client: OC,
        request: AuthorizationRequest,
        redirect_uri: str,
    ) -> AuthorizationResponse | None:
        """Validate request parameters against client configuration.

        Returns:
            Error response if validation fails, None if valid.
        """
        for param in ("request", "request_uri"):
            if getattr(request, param) is not None:
                return self._error_response(
                    redirect_uri,
                    request.state,
                    f"{param}_not_supported",
                    f"The {param} parameter is not supported.",
                )

        # Validate response_type
        if request.response_type != "code":
            return self._error_response(
                redirect_uri,
                request.state,
                "unsupported_response_type",
                "Only 'code' response type is supported.",
            )

        # Validate scope
        if request.scope:
            try:
                self.client_service.validate_scope(client, request.scope)
            except InvalidScopeError as e:
                return self._error_response(
                    redirect_uri, request.state, "invalid_scope", str(e)
                )

        # Validate grant type is allowed
        try:
            self.client_service.validate_grant_type(client, "authorization_code")
        except InvalidGrantTypeError:
            return self._error_response(
                redirect_uri,
                request.state,
                "unauthorized_client",
                "Client is not authorized for authorization_code grant.",
            )

        if problem := self._pkce_problem(client, request):
            return self._error_response(
                redirect_uri, request.state, "invalid_request", problem
            )

        return None

    def _pkce_problem(self, client: OC, request: AuthorizationRequest) -> str | None:
        """What is wrong with the request's PKCE parameters, if anything.

        PKCE: always for public clients (S256 only). A confidential client
        may skip it when the endpoint, or the client itself, does not
        require it.
        """
        if request.code_challenge is not None and not _CODE_CHALLENGE.fullmatch(
            request.code_challenge
        ):
            return "Bad code_challenge."
        if request.code_challenge_method not in ("S256", "plain"):
            return "Unsupported code_challenge_method."
        if request.code_challenge is None:
            if client.is_public_client() or (self.require_pkce and client.require_pkce):
                return "code_challenge is required."
        elif client.is_public_client() and request.code_challenge_method != "S256":
            return "Public clients must use S256 code_challenge_method."
        return None

    async def _handle_grant_check(
        self,
        client: OC,
        subject_id: typing.Any,
        redirect_uri: str,
        request: AuthorizationRequest,
        consent_data: ConsentData,
        *,
        auth_time: datetime | None,
        force_consent: bool = False,
    ) -> AuthorizationResponse:
        """Issue a code if a grant covers the scopes, else require consent."""
        try:
            grant = await self.grant_repository.get_one_by(
                client_id=client.client_id,
                subject_id=subject_id,
            )
        except DoesNotExist:
            grant = None
        covered = grant is not None and _scopes(request.scope) <= _scopes(grant.scope)
        if covered and not force_consent:
            return await self._generate_authorization_code(
                client=client,
                subject_id=subject_id,
                redirect_uri=redirect_uri,
                request=request,
                auth_time=auth_time,
            )

        # Need consent. The token ties the consent form to this subject
        # and request, so a cross-site POST cannot grant access (CSRF).
        expires = int((datetime.now(UTC) + CONSENT_TOKEN_LIFETIME).timestamp())
        token = self._consent_token(subject_id, request, expires)
        return AuthorizationResponse(
            requires_consent=True,
            consent_data=dataclasses.replace(consent_data, consent_token=token),
        )

    def _consent_token(
        self, subject_id: typing.Any, request: AuthorizationRequest, expires: int
    ) -> str:
        """``<expiry>.<HMAC>`` over the subject and every request parameter."""
        return f"{expires}.{self._request_mac('consent', subject_id, request, expires)}"

    def _request_mac(
        self,
        purpose: str,
        subject_id: typing.Any,
        request: AuthorizationRequest,
        stamp: int,
    ) -> str:
        """An HMAC over `purpose`, the subject and every request parameter."""
        message = json.dumps([
            purpose,
            str(subject_id),
            request.client_id,
            request.redirect_uri or "",
            request.scope,
            request.state,
            request.code_challenge,
            _challenge_method(request),
            request.nonce,
            stamp,
        ])
        return hmac.new(
            self.code_hash_key.encode(), message.encode(), "sha256"
        ).hexdigest()

    def _consent_token_is_valid(
        self, token: str, subject_id: typing.Any, request: AuthorizationRequest
    ) -> bool:
        expires, _, _ = token.partition(".")
        if not _CONSENT_EXPIRY.fullmatch(expires):
            return False
        if int(expires) < datetime.now(UTC).timestamp():
            return False
        expected = self._consent_token(subject_id, request, int(expires))
        return hmac.compare_digest(token.encode(), expected.encode())

    async def handle_consent(
        self,
        payload: dict[str, typing.Any],
        subject: SubjectLike | str,
        *,
        auth_time: datetime | None = None,
    ) -> AuthorizationResponse:
        """Handle consent form submission.

        Args:
            payload: Form data from consent submission.
            subject: The authenticated subject, or its id as a string.
            auth_time: When the subject signed in, if known (for the ID token).

        Returns:
            Authorization response with redirect.
        """
        try:
            request = ConsentRequest.model_validate(payload)
        except ValidationError as e:
            return AuthorizationResponse(
                error="invalid_request",
                error_description=invalid_parameter(e),
            )

        resolved = await self._validate_client_and_redirect(request)
        if isinstance(resolved, AuthorizationResponse):
            return resolved
        client, redirect_uri = resolved

        error = self._validate_request_params(client, request, redirect_uri)
        if error:
            return error

        subject_id = _subject_id(subject)

        # Refused without a redirect: the form did not come from our page.
        if not self._consent_token_is_valid(request.consent_token, subject_id, request):
            return AuthorizationResponse(
                error="invalid_request",
                error_description="The consent form has expired or is invalid.",
            )

        # Handle denial
        if not request.approved:
            return self._error_response(
                redirect_uri,
                request.state,
                "access_denied",
                "The user denied the authorization request.",
            )

        await self._record_grant(client.client_id, subject_id, request.scope)

        # Generate authorization code
        return await self._generate_authorization_code(
            client=client,
            subject_id=subject_id,
            redirect_uri=redirect_uri,
            request=request,
            auth_time=auth_time,
        )

    async def _record_grant(
        self, client_id: str, subject_id: typing.Any, scope: str | None
    ) -> None:
        """Create the subject's grant for this client, or extend an existing one.

        An existing grant keeps its scopes and gains the new ones; its
        `granted_at` becomes now. A failure propagates: a code issued
        without its grant would leave the consent unrecorded, and the next
        request would ask for it again.
        """
        now = datetime.now(UTC)
        try:
            grant = await self.grant_repository.get_one_by(
                client_id=client_id, subject_id=subject_id
            )
        except DoesNotExist:
            await self.grant_repository.create(
                client_id=client_id,
                subject_id=subject_id,
                granted_at=now,
                scope=scope or "",
            )
            return
        merged = " ".join(sorted(_scopes(grant.scope) | _scopes(scope)))
        await self.grant_repository.update_obj(grant, granted_at=now, scope=merged)

    async def _generate_authorization_code(
        self,
        client: OC,
        subject_id: typing.Any,
        redirect_uri: str,
        request: AuthorizationRequest,
        auth_time: datetime | None,
    ) -> AuthorizationResponse:
        """Generate an authorization code and return redirect response.

        The code records the redirect URI only if the client sent one: the
        token request must then repeat it (RFC 6749 §4.1.3), and need not
        otherwise.
        """
        code, code_hash = generate_token_hash_pair(
            self.code_hash_key, prefix=self.code_prefix
        )
        await self.authorization_code_repository.create(
            code=code_hash,
            client_id=client.client_id,
            subject_id=subject_id,
            expires_at=datetime.now(UTC) + self.code_lifetime,
            response_type="code",
            redirect_uri=request.redirect_uri,
            scope=request.scope or "",
            code_challenge=request.code_challenge,
            code_challenge_method=_challenge_method(request),
            nonce=request.nonce,
            auth_time=auth_time,
        )

        return AuthorizationResponse(
            redirect_uri=redirect_uri,
            code=code,
            state=request.state,
        )

    def _error_response(
        self,
        redirect_uri: str | None,
        state: str | None,
        error: str,
        error_description: str,
    ) -> AuthorizationResponse:
        """Create an error response that redirects to the client."""
        return AuthorizationResponse(
            redirect_uri=redirect_uri,
            state=state,
            error=error,
            error_description=error_description,
        )


def _subject_id(subject: SubjectLike | str) -> typing.Any:
    return subject if isinstance(subject, str) else subject.id


__all__ = [
    "AuthorizationEndpoint",
    "AuthorizationRequest",
    "AuthorizationResponse",
    "ConsentData",
    "ConsentRequest",
]
