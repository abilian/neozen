"""Back-channel logout from `neozen serve` (OpenID Connect Back-Channel Logout 1.0).

When an end user signs out of `neozen serve`, each client they gave a
grant to and that registered a `backchannel_logout_uri` gets a logout
token, so it ends that user's sessions too. The token names the subject
and no session (`sid`): the client ends all of them.

The tokens are made in the request, the POSTs sent after the response:
a slow or unreachable client delays nobody's sign-out. A delivery that
fails is logged and not retried (§2.8 lets the provider give up).

ponytail: only `neozen serve`'s own sign-out sends them. A session
revoked from the console, a password change or a deactivation sends
none: that waits on how core services emit events (ADR 002).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

from neozen.core.oauth.client_service import OAuthClientService
from neozen.core.oauth.exceptions import ClientInactiveError, ClientNotFoundError
from neozen.core.oidc.logout_token import LogoutTokenGenerator
from neozen.storage.sqlalchemy.oauth_repositories import OAuthGrantRepository

logger = logging.getLogger(__name__)

# A client that takes longer is given up on (§2.8).
DELIVERY_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class LogoutNotice:
    """A logout token, and where to post it."""

    client_id: str
    uri: str
    token: str


@dataclass(frozen=True)
class BackchannelLogout:
    """The logout notices for a subject, and their delivery."""

    client_service: OAuthClientService[Any]
    grants: OAuthGrantRepository
    tokens: LogoutTokenGenerator

    async def notices(self, subject_id: str) -> list[LogoutNotice]:
        """One per client the subject granted access that wants them."""
        notices = []
        for grant in await self.grants.get_many_by(subject_id=subject_id):
            try:
                client = await self.client_service.get_active_client(grant.client_id)
            except (ClientNotFoundError, ClientInactiveError):
                continue  # nothing to tell a client that is gone
            if client.backchannel_logout_uri:
                notices.append(
                    LogoutNotice(
                        client.client_id,
                        client.backchannel_logout_uri,
                        await self.tokens.generate(subject_id, client.client_id),
                    )
                )
        return notices


async def deliver(http: httpx.AsyncClient, notices: list[LogoutNotice]) -> None:
    """POST each logout token (§2.5); log the ones that don't arrive."""
    for notice in notices:
        try:
            response = await http.post(
                notice.uri,
                data={"logout_token": notice.token},
                timeout=DELIVERY_TIMEOUT_SECONDS,
            )
        except httpx.HTTPError as e:
            # ken: no retry by design (§2.8); the sign-out already happened
            logger.warning("Back-channel logout to %s failed: %s", notice.client_id, e)
            continue
        if response.status_code not in {200, 204}:
            logger.warning(
                "Back-channel logout to %s answered %s",
                notice.client_id,
                response.status_code,
            )


__all__ = ["BackchannelLogout", "LogoutNotice", "deliver"]
