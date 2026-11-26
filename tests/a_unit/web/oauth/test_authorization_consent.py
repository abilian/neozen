"""Consent submission must not trust the parameters echoed back by the form."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta

import pytest
from pwdlib import PasswordHash

from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.types import CodeChallengeMethod
from neozen.core.subject import Subject
from neozen.web.oauth.authorization_endpoint import (
    AuthorizationEndpoint,
    AuthorizationRequest,
    AuthorizationResponse,
)
from tests.a_unit.core.oauth import stubs
from tests.conftest import MockStorage

REGISTERED_URI = "https://app.example.com/callback"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@dataclasses.dataclass
class Client(stubs.MockOAuthClient):
    client_name: str = "App"
    client_type: str = "confidential"
    redirect_uris: str = json.dumps([REGISTERED_URI])
    allowed_scopes: str = "openid profile"
    allowed_grant_types: str = "authorization_code"


@dataclasses.dataclass
class Grant:
    client_id: str
    subject_id: str
    granted_at: datetime
    scope: str


@dataclasses.dataclass
class AuthCode:
    code: str
    client_id: str
    subject_id: str
    expires_at: datetime
    response_type: str
    redirect_uri: str | None
    scope: str
    code_challenge: str | None
    code_challenge_method: CodeChallengeMethod | None
    nonce: str | None = None
    auth_time: datetime | None = None
    used_at: datetime | None = None


@dataclasses.dataclass
class User(Subject):
    id: str = "alice"


@pytest.fixture
def codes() -> MockStorage[AuthCode]:
    return MockStorage(AuthCode)


def _endpoint(
    client: Client, codes: MockStorage[AuthCode], *, require_pkce: bool = True
) -> AuthorizationEndpoint:
    return AuthorizationEndpoint(
        client_service=OAuthClientService(
            MockStorage(Client, [client]), PasswordHash.recommended()
        ),
        grant_repository=MockStorage(Grant),
        authorization_code_repository=codes,
        code_hash_key="test-key",
        require_pkce=require_pkce,
    )


def _consent(**overrides: str | bool) -> dict[str, str | bool]:
    return {
        "client_id": "app",
        "redirect_uri": REGISTERED_URI,
        "scope": "openid",
        "state": "xyz",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "approved": True,
        **overrides,
    }


async def _submit(
    endpoint: AuthorizationEndpoint,
    payload: dict[str, str | bool],
    subject: User,
) -> AuthorizationResponse:
    """Load the consent page as a browser would, then post the form back.

    The form carries the consent token the page was rendered with.
    """
    query = {k: v for k, v in payload.items() if k != "approved"}
    page = await endpoint.handle_authorization_request(
        {"response_type": "code", **query}, subject
    )
    if page.consent_data and page.consent_data.consent_token:
        payload = {"consent_token": page.consent_data.consent_token, **payload}
    return await endpoint.handle_consent(payload, subject)


@pytest.mark.anyio
class TestHandleConsent:
    async def test_valid_consent_issues_code(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        response = await _submit(_endpoint(Client("app"), codes), _consent(), User())
        assert response.error is None
        assert response.code
        assert response.redirect_uri == REGISTERED_URI

    async def test_unregistered_redirect_uri_is_rejected(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        response = await _submit(
            _endpoint(Client("app"), codes),
            _consent(redirect_uri="https://evil.example.com/steal"),
            User(),
        )
        assert response.error == "invalid_request"
        assert response.redirect_uri is None
        assert await codes.count() == 0

    async def test_denial_with_unregistered_redirect_uri_does_not_redirect(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        response = await _submit(
            _endpoint(Client("app"), codes),
            _consent(redirect_uri="https://evil.example.com/", approved=False),
            User(),
        )
        assert response.redirect_uri is None

    async def test_scope_beyond_client_allowance_is_rejected(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        response = await _submit(
            _endpoint(Client("app"), codes), _consent(scope="openid admin"), User()
        )
        assert response.error == "invalid_scope"
        assert await codes.count() == 0

    async def test_public_client_cannot_downgrade_to_plain(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        client = Client("app", client_type="public")
        response = await _submit(
            _endpoint(client, codes), _consent(code_challenge_method="plain"), User()
        )
        assert response.error == "invalid_request"
        assert await codes.count() == 0


def _consent_without_pkce() -> dict[str, str | bool]:
    payload = _consent()
    del payload["code_challenge"], payload["code_challenge_method"]
    return payload


@pytest.mark.anyio
class TestRequirePKCE:
    async def test_pkce_required_by_default(self, codes: MockStorage[AuthCode]) -> None:
        response = await _submit(
            _endpoint(Client("app"), codes), _consent_without_pkce(), User()
        )
        assert response.error == "invalid_request"
        assert await codes.count() == 0

    async def test_confidential_client_may_skip_pkce_when_not_required(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes, require_pkce=False)
        response = await _submit(endpoint, _consent_without_pkce(), User())
        assert response.code
        [code] = await codes.get_many_by()
        assert code.code_challenge is None
        assert code.code_challenge_method is None

    async def test_public_client_always_needs_pkce(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        client = Client("app", client_type="public")
        endpoint = _endpoint(client, codes, require_pkce=False)
        response = await _submit(endpoint, _consent_without_pkce(), User())
        assert response.error == "invalid_request"
        assert await codes.count() == 0

    async def test_empty_pkce_form_fields_count_as_absent(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        """A consent form renders absent values as empty hidden fields."""
        endpoint = _endpoint(Client("app"), codes, require_pkce=False)
        payload = _consent(code_challenge="", code_challenge_method="")
        response = await _submit(endpoint, payload, User())
        assert response.code


@pytest.mark.anyio
class TestExistingGrant:
    """A grant skips consent only for the scopes it covers."""

    async def _authorize(
        self, endpoint: AuthorizationEndpoint, scope: str
    ) -> AuthorizationResponse:
        query = {k: v for k, v in _consent(scope=scope).items() if k != "approved"}
        return await endpoint.handle_authorization_request(
            {"response_type": "code", **query}, User()
        )

    async def test_covered_scope_skips_consent(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _submit(endpoint, _consent(scope="openid profile"), User())

        response = await self._authorize(endpoint, "openid")

        assert response.code

    async def test_wider_scope_needs_consent_again(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _submit(endpoint, _consent(scope="openid"), User())

        response = await self._authorize(endpoint, "openid profile")

        assert response.requires_consent
        assert response.code is None

    async def test_consent_widens_the_grant(self, codes: MockStorage[AuthCode]) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _submit(endpoint, _consent(scope="openid"), User())
        await _submit(endpoint, _consent(scope="profile"), User())

        response = await self._authorize(endpoint, "openid profile")

        assert response.code


@pytest.mark.anyio
async def test_defaulted_redirect_uri_is_not_recorded(
    codes: MockStorage[AuthCode],
) -> None:
    """The token request need not repeat a redirect_uri it never sent."""
    payload = _consent()
    del payload["redirect_uri"]
    response = await _submit(_endpoint(Client("app"), codes), payload, User())
    assert response.redirect_uri == REGISTERED_URI
    [code] = await codes.get_many_by()
    assert code.redirect_uri is None


@pytest.mark.anyio
async def test_a_consent_page_without_redirect_uri_posts_back(
    codes: MockStorage[AuthCode],
) -> None:
    """The page echoed the registered URI, which the token wasn't signed
    over: every client leaving redirect_uri out was refused."""
    endpoint = _endpoint(Client("app"), codes)
    query = {
        k: v for k, v in _consent().items() if k not in {"approved", "redirect_uri"}
    }
    page = await endpoint.handle_authorization_request(
        {"response_type": "code", **query}, User()
    )
    assert page.consent_data is not None
    echoed = {k: v or "" for k, v in dataclasses.asdict(page.consent_data).items()}

    response = await endpoint.handle_consent({**echoed, "approved": "true"}, User())

    assert response.error is None, response.error_description
    assert response.redirect_uri == REGISTERED_URI
    [code] = await codes.get_many_by()
    assert code.redirect_uri is None


@pytest.mark.anyio
async def test_redirect_uri_is_required_with_several_registered(
    codes: MockStorage[AuthCode],
) -> None:
    client = Client(
        "app", redirect_uris=json.dumps([REGISTERED_URI, "https://app.example.com/b"])
    )
    payload = _consent()
    del payload["redirect_uri"]
    response = await _submit(_endpoint(client, codes), payload, User())
    assert response.error == "invalid_request"
    assert response.redirect_uri is None


def test_redirect_keeps_the_registered_query_string() -> None:
    response = AuthorizationResponse(
        redirect_uri="https://app.example.com/cb?tenant=a", code="c", state="s"
    )
    assert (
        response.get_redirect_url()
        == "https://app.example.com/cb?tenant=a&code=c&state=s"
    )


@pytest.mark.anyio
async def test_nonce_is_recorded_on_the_code(codes: MockStorage[AuthCode]) -> None:
    payload = _consent(nonce="n-0S6_WzA2Mj")
    await _submit(_endpoint(Client("app"), codes), payload, User())
    [code] = await codes.get_many_by()
    assert code.nonce == "n-0S6_WzA2Mj"


@pytest.mark.anyio
class TestConsentToken:
    """The consent POST must come from the page NeoZen rendered (CSRF)."""

    async def _token(
        self, endpoint: AuthorizationEndpoint, subject: User, **overrides: str
    ) -> str:
        query = {k: v for k, v in _consent(**overrides).items() if k != "approved"}
        page = await endpoint.handle_authorization_request(
            {"response_type": "code", **query}, subject
        )
        assert page.consent_data
        assert page.consent_data.consent_token
        return page.consent_data.consent_token

    async def test_missing_token_is_refused(self, codes: MockStorage[AuthCode]) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await endpoint.handle_consent(_consent(), User())
        assert response.error == "invalid_request"
        assert response.redirect_uri is None
        assert await codes.count() == 0

    async def test_token_of_another_subject_is_refused(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        token = await self._token(endpoint, User(id="mallory"))
        payload = {**_consent(), "consent_token": token}
        response = await endpoint.handle_consent(payload, User())
        assert response.error == "invalid_request"
        assert await codes.count() == 0

    async def test_token_does_not_cover_a_changed_scope(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        token = await self._token(endpoint, User(), scope="openid")
        payload = {**_consent(scope="openid profile"), "consent_token": token}
        response = await endpoint.handle_consent(payload, User())
        assert response.error == "invalid_request"
        assert await codes.count() == 0

    async def test_expired_token_is_refused(self, codes: MockStorage[AuthCode]) -> None:
        endpoint = _endpoint(Client("app"), codes)
        request = AuthorizationRequest.model_validate({
            "response_type": "code",
            **{k: v for k, v in _consent().items() if k != "approved"},
        })
        token = endpoint._consent_token("alice", request, expires=1)
        payload = {**_consent(), "consent_token": token}
        response = await endpoint.handle_consent(payload, User())
        assert response.error == "invalid_request"


@pytest.mark.anyio
class TestAuthorizationRequestEdges:
    async def _authorize(
        self, endpoint: AuthorizationEndpoint, subject: User | None, **params: str
    ) -> AuthorizationResponse:
        query = {k: v for k, v in _consent(**params).items() if k != "approved"}
        return await endpoint.handle_authorization_request(
            {"response_type": "code", **query}, subject
        )

    async def test_redirect_uri_is_compared_as_registered(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        """An origin-only URI must not become "https://app.example.com/"."""
        client = Client("app", redirect_uris=json.dumps(["https://app.example.com"]))
        endpoint = _endpoint(client, codes)
        response = await self._authorize(
            endpoint, User(), redirect_uri="https://app.example.com"
        )
        assert response.requires_consent

    async def test_bad_code_challenge_goes_back_to_the_client(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await self._authorize(endpoint, User(), code_challenge="short")
        assert response.error == "invalid_request"
        assert response.redirect_uri == REGISTERED_URI

    async def test_prompt_none_without_a_session(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await self._authorize(endpoint, None, prompt="none")
        assert response.error == "login_required"
        assert response.redirect_uri == REGISTERED_URI

    async def test_prompt_none_without_consent(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await self._authorize(endpoint, User(), prompt="none")
        assert response.error == "consent_required"


def _authorize(**params: str) -> dict[str, str]:
    return {
        "response_type": "code",
        "client_id": "app",
        "redirect_uri": REGISTERED_URI,
        "scope": "openid",
        "state": "xyz",
        "code_challenge": CHALLENGE,
        **params,
    }


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("param", "error"),
    [
        ("request", "request_not_supported"),
        ("request_uri", "request_uri_not_supported"),
    ],
)
async def test_a_request_object_is_refused_rather_than_ignored(
    codes: MockStorage[AuthCode], param: str, error: str
) -> None:
    """Its parameters (state, nonce) would otherwise be dropped unseen."""
    endpoint = _endpoint(Client("app"), codes)
    response = await endpoint.handle_authorization_request(
        _authorize(**{param: "eyJhbGciOiJub25lIn0.e30."}), User()
    )

    assert (response.error, response.redirect_uri) == (error, REGISTERED_URI)


async def _grant(endpoint: AuthorizationEndpoint) -> None:
    """Alice already gave the app `openid`: no consent page in the way."""
    await endpoint.grant_repository.create(
        client_id="app",
        subject_id="alice",
        granted_at=datetime.now(UTC),
        scope="openid",
    )


@pytest.mark.anyio
class TestPrompt:
    @pytest.mark.parametrize("params", [{"prompt": "login"}, {"max_age": "60"}])
    async def test_without_the_sign_in_time_reauthentication_is_refused(
        self, codes: MockStorage[AuthCode], params: dict[str, str]
    ) -> None:
        """Not ignored: the client would take the old sign-in for a new one."""
        endpoint = _endpoint(Client("app"), codes)
        response = await endpoint.handle_authorization_request(
            _authorize(**params), User()
        )
        assert response.error == "login_required"

    @pytest.mark.parametrize("params", [{"prompt": "login"}, {"max_age": "60"}])
    async def test_a_sign_in_after_the_request_satisfies_it(
        self, codes: MockStorage[AuthCode], params: dict[str, str]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _grant(endpoint)
        long_ago = datetime.now(UTC) - timedelta(hours=1)

        to_sign_in = await endpoint.handle_authorization_request(
            _authorize(**params), User(), auth_time=long_ago
        )
        back = to_sign_in.login_params
        signed_in_at = datetime.now(UTC)
        issued = await endpoint.handle_authorization_request(
            back, User(), auth_time=signed_in_at
        )

        assert to_sign_in.requires_login
        assert back == {**_authorize(**params), "login_after": back["login_after"]}
        assert issued.code
        assert (await codes.get_many_by())[0].auth_time == signed_in_at

    async def test_an_anonymous_visitor_signs_in_and_comes_back(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _grant(endpoint)

        to_sign_in = await endpoint.handle_authorization_request(
            _authorize(prompt="login"), None
        )
        issued = await endpoint.handle_authorization_request(
            to_sign_in.login_params, User(), auth_time=datetime.now(UTC)
        )

        assert to_sign_in.requires_login
        assert issued.code

    async def test_a_recent_enough_sign_in_satisfies_max_age(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _grant(endpoint)
        a_minute_ago = datetime.now(UTC) - timedelta(minutes=1)

        recent = await endpoint.handle_authorization_request(
            _authorize(max_age="120"), User(), auth_time=a_minute_ago
        )
        too_old = await endpoint.handle_authorization_request(
            _authorize(max_age="30"), User(), auth_time=a_minute_ago
        )
        login = await endpoint.handle_authorization_request(
            _authorize(prompt="login"), User(), auth_time=a_minute_ago
        )

        assert recent.code
        assert too_old.requires_login
        assert login.requires_login

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param({"state": "another"}, id="another request"),
            pytest.param({"login_after": "1.0"}, id="a forged mark"),
            pytest.param({"login_after": None}, id="no mark"),
        ],
    )
    async def test_the_mark_only_serves_its_own_request(
        self, codes: MockStorage[AuthCode], change: dict[str, str | None]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await _grant(endpoint)
        to_sign_in = await endpoint.handle_authorization_request(
            _authorize(prompt="login"), User(), auth_time=datetime.now(UTC)
        )
        params = {**to_sign_in.login_params, **change}
        tampered = {k: v for k, v in params.items() if v is not None}

        again = await endpoint.handle_authorization_request(
            tampered, User(), auth_time=datetime.now(UTC) + timedelta(seconds=1)
        )

        assert again.requires_login

    async def test_a_sign_in_before_the_mark_does_not_satisfy_it(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        """The old session, coming back without signing in."""
        endpoint = _endpoint(Client("app"), codes)
        await _grant(endpoint)
        before = datetime.now(UTC) - timedelta(seconds=5)
        to_sign_in = await endpoint.handle_authorization_request(
            _authorize(prompt="login"), User(), auth_time=before
        )

        again = await endpoint.handle_authorization_request(
            to_sign_in.login_params, User(), auth_time=before
        )

        assert again.requires_login

    async def test_prompt_none_with_too_old_a_sign_in(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await endpoint.handle_authorization_request(
            _authorize(prompt="none", max_age="0"),
            User(),
            auth_time=datetime.now(UTC) - timedelta(minutes=1),
        )
        assert (response.error, response.redirect_uri) == (
            "login_required",
            REGISTERED_URI,
        )

    @pytest.mark.parametrize("max_age", ["-1", "soon", "1.5"])
    async def test_a_bad_max_age_goes_back_to_the_client(
        self, codes: MockStorage[AuthCode], max_age: str
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await endpoint.handle_authorization_request(
            _authorize(max_age=max_age), User(), auth_time=datetime.now(UTC)
        )
        assert (response.error, response.redirect_uri) == (
            "invalid_request",
            REGISTERED_URI,
        )

    async def test_none_cannot_be_combined(self, codes: MockStorage[AuthCode]) -> None:
        endpoint = _endpoint(Client("app"), codes)
        response = await endpoint.handle_authorization_request(
            _authorize(prompt="none consent"), User()
        )
        assert response.error == "invalid_request"

    async def test_consent_is_asked_even_with_a_grant(
        self, codes: MockStorage[AuthCode]
    ) -> None:
        endpoint = _endpoint(Client("app"), codes)
        await endpoint.grant_repository.create(
            client_id="app",
            subject_id="alice",
            granted_at=datetime.now(UTC),
            scope="openid",
        )

        without = await endpoint.handle_authorization_request(_authorize(), User())
        forced = await endpoint.handle_authorization_request(
            _authorize(prompt="consent"), User()
        )

        assert not without.requires_consent
        assert forced.requires_consent


@pytest.mark.anyio
@pytest.mark.parametrize(
    "token",
    ["9999999999.é", "².abc", "9" * 5000 + ".abc", "garbage", "", "9999999999.abc"],
)
async def test_malformed_consent_tokens_are_refused(
    codes: MockStorage[AuthCode], token: str
) -> None:
    response = await _endpoint(Client("app"), codes).handle_consent(
        {**_consent(), "consent_token": token}, User()
    )
    assert response.code is None
    assert response.error


@pytest.mark.anyio
@pytest.mark.parametrize(
    "tampered",
    [
        {"redirect_uri": "https://app.example.com/other"},
        {"state": "other"},
        {"code_challenge": "A" * 43},
        {"nonce": "other"},
        {"scope": "openid profile"},
    ],
    ids=lambda t: next(iter(t)),
)
async def test_every_request_parameter_is_bound_to_the_consent_token(
    codes: MockStorage[AuthCode], tampered: dict[str, str]
) -> None:
    client = Client(
        "app",
        redirect_uris=json.dumps([REGISTERED_URI, "https://app.example.com/other"]),
    )
    endpoint = _endpoint(client, codes)
    page = await endpoint.handle_authorization_request(_authorize(), User())
    assert page.consent_data is not None
    token = page.consent_data.consent_token

    response = await endpoint.handle_consent(
        {**_consent(**tampered), "consent_token": token}, User()
    )

    assert response.code is None
    assert response.error
