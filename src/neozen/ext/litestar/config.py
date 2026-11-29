"""Configuration for NeoZen Litestar extension."""

from __future__ import annotations

import typing
from dataclasses import dataclass, field

from neozen.core.api_tokens import ApiTokenValidator, check_api_token_prefix
from neozen.web.auth import AuthBackendBase, SameSitePolicy, SubjectLoader

if typing.TYPE_CHECKING:
    from litestar import Response


@dataclass
class NeoZenConfig(AuthBackendBase):
    """Configuration for NeoZen Litestar integration.

    This configuration is passed to NeoZenPlugin to set up authentication.

    Example:
        async def load_subject(subject_id: str) -> Subject | None:
            return await user_repo.get(subject_id)

        config = NeoZenConfig(
            session_service=session_service,
            subject_loader=load_subject,
            login_path="/login",
        )

        app = Litestar(
            plugins=[NeoZenPlugin(config)],
        )
    """

    # Authentication paths
    login_path: str | None = "/login"
    exclude_paths: list[str] = field(default_factory=list)

    # Personal API tokens, which open only the routes `api_token_required`
    # guards: `ApiTokenServiceFactory` on NeoZen's SQL storage.
    api_tokens: ApiTokenValidator | None = None

    def __post_init__(self) -> None:
        """Refuse an API tokens' prefix that a session token could have.

        Raises:
            ValueError: See `check_api_token_prefix`.
        """
        if self.api_tokens is not None:
            check_api_token_prefix(
                self.api_tokens.prefix,
                session_prefix=self.session_service.token_prefix,
            )

    def set_session_cookie(
        self, response: Response, token: str, *, remember: bool = True
    ) -> None:
        """Set the session cookie on a response.

        Args:
            response: The response to set the cookie on.
            token: The session token.
            remember: Keep it after the browser closes.
        """
        kwargs = self._get_cookie_kwargs(remember=remember)
        response.set_cookie(self.cookie_name, token, **kwargs)

    def delete_session_cookie(self, response: Response) -> None:
        """Delete the session cookie from a response.

        Args:
            response: The response to delete the cookie from.
        """
        # Expired with the attributes it was set with: a browser keeps a
        # Secure or SameSite=None cookie that an unsecured deletion names.
        kwargs = self._get_cookie_kwargs()
        kwargs["max_age"] = 0
        response.set_cookie(self.cookie_name, "", **kwargs)


__all__ = ["NeoZenConfig", "SameSitePolicy", "SubjectLoader"]
