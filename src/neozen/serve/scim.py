"""SCIM 2.0 in `neozen serve`, for identity providers that provision.

Users and groups, mounted under `/scim/v2` when `[oauth_server] scim_clients` names the
clients allowed. A request carries one of their access tokens, with the
`scim` scope, as a bearer token (`may_provision`); the discovery
endpoints are public (RFC 7644 §4). The groups are those the directory
keeps (`DIRECTORY`), for all its clients; administrators' aren't seen.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from typing import Any

from litestar import Request, Response, Router, delete, get, patch, post, put
from litestar.di import NamedDependency, Provide
from litestar.params import FromPath
from pwdlib import PasswordHash

from neozen.core.oauth.services import OAuthTokenService
from neozen.core.scim import SCIMGroupService, SCIMUserService, may_provision
from neozen.core.scim.errors import SCIMError, SCIMValidationError
from neozen.storage.sqlalchemy import SubjectRepository
from neozen.storage.sqlalchemy.scim import SCIMGroupAdapter, SCIMSubjectAdapter
from neozen.web.oauth.http import Transaction, in_transaction
from neozen.web.scim import (
    DiscoveryEndpoints,
    GroupsEndpoint,
    ServiceProviderConfig,
    UsersEndpoint,
)

SCIM_PATH = "/scim/v2"
# The keeper of the groups: the directory, whichever of `scim_clients` sends them.
DIRECTORY = "scim"
SCIM_MEDIA_TYPE = "application/scim+json"


class _Unauthorized(Exception):
    """No bearer token, or one that may not provision."""


def _scim(body: Any, status: int = 200) -> Response:
    return Response(content=body, status_code=status, media_type=SCIM_MEDIA_TYPE)


def _bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


async def _json(request: Request) -> Any:
    try:
        return json.loads(await request.body())
    except ValueError as e:
        msg = f"The body isn't JSON: {e}"
        raise SCIMValidationError(msg) from e


@dataclass(frozen=True)
class _Provisioning:
    """Runs a SCIM operation for a provisioning client, in one transaction."""

    token_service: OAuthTokenService[Any, Any, Any, Any]
    transaction: Transaction
    client_ids: Collection[str]

    async def __call__(
        self, request: Request, work: Callable[[], Awaitable[Any]], status: int = 200
    ) -> Response:
        async def checked() -> Any:
            token = _bearer(request)
            introspected = (
                None
                if token is None
                else await self.token_service.introspect_access_token(token)
            )
            if not may_provision(introspected, client_ids=self.client_ids):
                raise _Unauthorized
            return await work()

        try:
            body = await in_transaction(self.transaction, checked)
        except _Unauthorized:
            return Response(
                content=SCIMError("Not authorized", status=401).to_response(),
                status_code=401,
                media_type=SCIM_MEDIA_TYPE,
                headers={"WWW-Authenticate": 'Bearer realm="scim"'},
            )
        except SCIMError as e:
            return _scim(e.to_response(), e.status)
        except RecursionError:
            too_deep = SCIMValidationError("The body is nested too deeply")
            return _scim(too_deep.to_response(), too_deep.status)
        if body is None:
            return Response(None, status_code=204)
        answer = _scim(body, status)
        if status == 201:  # RFC 7644 §3.3
            answer.headers["Location"] = body["meta"]["location"]
        return answer


@dataclass(frozen=True)
class _SCIM:
    """What the SCIM routes run on, given them as the `scim` dependency."""

    provisioning: _Provisioning
    users: UsersEndpoint
    groups: GroupsEndpoint
    discovery: DiscoveryEndpoints


@get("/Users")
async def list_users(request: Request, scim: NamedDependency[_SCIM]) -> Response:
    return await scim.provisioning(
        request, lambda: scim.users.list(dict(request.query_params))
    )


@post("/Users")
async def create_user(request: Request, scim: NamedDependency[_SCIM]) -> Response:
    async def work() -> Any:
        return await scim.users.create(await _json(request))

    return await scim.provisioning(request, work, status=201)


@get("/Users/{user_id:str}")
async def get_user(
    request: Request, scim: NamedDependency[_SCIM], user_id: FromPath[str]
) -> Response:
    return await scim.provisioning(request, lambda: scim.users.get(user_id))


@put("/Users/{user_id:str}")
async def replace_user(
    request: Request, scim: NamedDependency[_SCIM], user_id: FromPath[str]
) -> Response:
    async def work() -> Any:
        return await scim.users.replace(user_id, await _json(request))

    return await scim.provisioning(request, work)


@patch("/Users/{user_id:str}")
async def patch_user(
    request: Request, scim: NamedDependency[_SCIM], user_id: FromPath[str]
) -> Response:
    async def work() -> Any:
        return await scim.users.patch(user_id, await _json(request))

    return await scim.provisioning(request, work)


# Its Response sets the status: 204, or an error with a body.
@delete("/Users/{user_id:str}", status_code=200)
async def delete_user(
    request: Request, scim: NamedDependency[_SCIM], user_id: FromPath[str]
) -> Response:
    return await scim.provisioning(request, lambda: scim.users.delete(user_id))


@get("/Groups")
async def list_groups(request: Request, scim: NamedDependency[_SCIM]) -> Response:
    return await scim.provisioning(
        request, lambda: scim.groups.list(dict(request.query_params))
    )


@post("/Groups")
async def create_group(request: Request, scim: NamedDependency[_SCIM]) -> Response:
    async def work() -> Any:
        return await scim.groups.create(await _json(request))

    return await scim.provisioning(request, work, status=201)


@get("/Groups/{group_id:str}")
async def get_group(
    request: Request, scim: NamedDependency[_SCIM], group_id: FromPath[str]
) -> Response:
    return await scim.provisioning(
        request, lambda: scim.groups.get(group_id, dict(request.query_params))
    )


@put("/Groups/{group_id:str}")
async def replace_group(
    request: Request, scim: NamedDependency[_SCIM], group_id: FromPath[str]
) -> Response:
    async def work() -> Any:
        return await scim.groups.replace(group_id, await _json(request))

    return await scim.provisioning(request, work)


@patch("/Groups/{group_id:str}")
async def patch_group(
    request: Request, scim: NamedDependency[_SCIM], group_id: FromPath[str]
) -> Response:
    async def work() -> Any:
        return await scim.groups.patch(group_id, await _json(request))

    return await scim.provisioning(request, work)


# Its Response sets the status: 204, or an error with a body.
@delete("/Groups/{group_id:str}", status_code=200)
async def delete_group(
    request: Request, scim: NamedDependency[_SCIM], group_id: FromPath[str]
) -> Response:
    return await scim.provisioning(request, lambda: scim.groups.delete(group_id))


@get("/ServiceProviderConfig")
async def service_provider_config(scim: NamedDependency[_SCIM]) -> Response:
    return _scim(await scim.discovery.service_provider_config_handler())


@get("/ResourceTypes")
async def resource_types(scim: NamedDependency[_SCIM]) -> Response:
    return _scim(await scim.discovery.resource_types_handler())


@get("/Schemas")
async def schemas(scim: NamedDependency[_SCIM]) -> Response:
    return _scim(await scim.discovery.schemas_handler())


def scim_handlers(
    token_service: OAuthTokenService[Any, Any, Any, Any],
    transaction: Transaction,
    subjects: SubjectRepository,
    *,
    client_ids: Collection[str],
    base_url: str,
) -> Router:
    """The SCIM routes, on the provider's repositories and transaction."""
    resources_url = f"{base_url}{SCIM_PATH}"
    scim = _SCIM(
        provisioning=_Provisioning(token_service, transaction, client_ids),
        users=UsersEndpoint(
            SCIMUserService(
                SCIMSubjectAdapter(subjects, PasswordHash.recommended()),
                base_url=resources_url,
            )
        ),
        groups=GroupsEndpoint(
            SCIMGroupService(
                SCIMGroupAdapter(subjects.session, DIRECTORY), base_url=resources_url
            )
        ),
        discovery=DiscoveryEndpoints(
            ServiceProviderConfig(patch_supported=True, change_password_supported=True),
        ),
    )
    return Router(
        path=SCIM_PATH,
        route_handlers=[
            list_users,
            create_user,
            get_user,
            replace_user,
            patch_user,
            delete_user,
            list_groups,
            create_group,
            get_group,
            replace_group,
            patch_group,
            delete_group,
            service_provider_config,
            resource_types,
            schemas,
        ],
        dependencies={"scim": Provide(lambda: scim, sync_to_thread=False)},
        # Bearer tokens, not the console's session: no cookie, no CSRF.
        opt={"exclude_from_auth": True, "exclude_from_csrf": True},
    )


__all__ = ["SCIM_PATH", "scim_handlers"]
