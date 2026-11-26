"""The permission checks and session backend the framework adapters share."""

from __future__ import annotations

import dataclasses
from datetime import timedelta
from typing import Any

import pytest
from litestar import Response as LitestarResponse
from starlette.responses import Response as StarletteResponse

from neozen.core.authz import Permission
from neozen.core.session import SessionNotFoundError, SessionService
from neozen.ext.litestar import NeoZenConfig
from neozen.ext.starlette import NeoZenBackend
from neozen.web.auth import AuthBackendBase
from neozen.web.auth.permissions import (
    check_user_permission,
    check_user_permissions,
    check_user_roles_any,
)
from tests.conftest import MockStorage


@dataclasses.dataclass
class User:
    roles: list[str] = dataclasses.field(default_factory=list)
    permissions: list[str] = dataclasses.field(default_factory=list)


class PolicyUser:
    """A user deciding for itself, through `has_permission` and `has_role`."""

    def has_permission(self, required: Permission) -> bool:
        return required.resource == "report"

    def has_role(self, name: str) -> bool:
        return name == "auditor"


class TestPermissions:
    @pytest.mark.parametrize(
        ("granted", "required", "allowed"),
        [
            ("article:edit", "article:edit", True),
            ("article:*", "article:delete", True),
            ("*:*", "user:delete", True),
            ("article:edit", "article:delete", False),
            ("article:edit", "user:edit", False),
        ],
    )
    def test_permissions_attribute(
        self, granted: str, required: str, allowed: bool
    ) -> None:
        user = User(permissions=[granted])
        assert check_user_permission(user, required) is allowed

    def test_has_permission_method_wins_over_the_attribute(self) -> None:
        assert check_user_permission(PolicyUser(), "report:read")
        assert not check_user_permission(PolicyUser(), "user:read")

    def test_the_first_missing_permission_is_named(self) -> None:
        user = User(permissions=["article:read"])
        assert check_user_permissions(user, ["article:read"]) is None
        missing = check_user_permissions(user, ["article:read", "article:edit"])
        assert missing == "article:edit"

    def test_any_of_the_roles_will_do(self) -> None:
        assert check_user_roles_any(User(roles=["editor"]), ["admin", "editor"])
        assert not check_user_roles_any(User(roles=["reader"]), ["admin", "editor"])
        assert check_user_roles_any(PolicyUser(), ["auditor"])
        assert not check_user_roles_any(object(), ["admin"])


class OneTokenSessions(SessionService[Any]):
    """Knows the token "good"; revoking anything else is an error."""

    def __init__(self) -> None:
        super().__init__(MockStorage(object), "key", lifetime=timedelta(days=30))
        self.revoked: list[str] = []
        self.session: Any = object()

    async def validate_session(
        self, token: str, *, update_activity: bool = True
    ) -> Any:
        if token != "good":
            raise SessionNotFoundError
        return self.session

    async def revoke_session_by_token(self, token: str) -> None:
        if token != "good":
            raise SessionNotFoundError
        self.revoked.append(token)


@pytest.mark.anyio
class TestAuthBackend:
    @pytest.fixture
    def sessions(self) -> OneTokenSessions:
        return OneTokenSessions()

    @pytest.fixture
    def backend(self, sessions: OneTokenSessions) -> AuthBackendBase:
        async def no_subject(subject_id: str) -> None:
            return None

        return AuthBackendBase(sessions, no_subject)

    async def test_an_invalid_token_gives_no_session(
        self, backend: AuthBackendBase, sessions: OneTokenSessions
    ) -> None:
        assert await backend.get_session("good") is sessions.session
        assert await backend.get_session("bad") is None

    async def test_revoking_an_unknown_session_is_quiet(
        self, backend: AuthBackendBase, sessions: OneTokenSessions
    ) -> None:
        await backend.revoke_session("bad")
        await backend.revoke_session("good")
        assert sessions.revoked == ["good"]


@pytest.mark.parametrize("adapter", ["starlette", "litestar"])
@pytest.mark.parametrize(("remember", "lasts"), [(True, True), (False, False)])
def test_only_a_remembered_sign_in_outlives_the_browser(
    adapter: str, remember: bool, lasts: bool
) -> None:

    async def no_subject(subject_id: str) -> None:
        return None

    if adapter == "starlette":
        response = StarletteResponse()
        backend = NeoZenBackend(OneTokenSessions(), no_subject)
        backend.set_session_cookie(response, "t", remember=remember)
        cookie = response.headers["set-cookie"]
    else:
        litestar_response = LitestarResponse(None)
        config = NeoZenConfig(OneTokenSessions(), no_subject)
        config.set_session_cookie(litestar_response, "t", remember=remember)
        cookie = litestar_response.cookies[0].to_header()
    assert ("Max-Age" in cookie) is lasts
    if lasts:  # as long as the session, not a default of its own
        assert "Max-Age=2592000" in cookie


def test_a_cookie_max_age_overrides_the_session_lifetime() -> None:
    async def no_subject(subject_id: str) -> None:
        return None

    backend = AuthBackendBase(
        OneTokenSessions(),
        no_subject,
        cookie_max_age=timedelta(hours=1),
    )
    assert backend._get_cookie_kwargs(remember=True)["max_age"] == 3600


@pytest.mark.parametrize("adapter", ["starlette", "litestar"])
def test_the_cookie_is_deleted_with_the_attributes_it_was_set_with(
    adapter: str,
) -> None:
    """A deletion without Secure doesn't remove a Secure or __Host- cookie."""

    async def no_subject(subject_id: str) -> None:
        return None

    if adapter == "starlette":
        response = StarletteResponse()
        NeoZenBackend(OneTokenSessions(), no_subject).delete_session_cookie(response)
        cookie = response.headers["set-cookie"]
    else:
        litestar_response = LitestarResponse(None)
        NeoZenConfig(OneTokenSessions(), no_subject).delete_session_cookie(
            litestar_response
        )
        cookie = litestar_response.cookies[0].to_header()
    assert "Max-Age=0" in cookie
    assert "Secure" in cookie
    assert "SameSite=lax" in cookie.replace("Lax", "lax")
