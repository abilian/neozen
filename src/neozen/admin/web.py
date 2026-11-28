"""Helpers shared by the admin console's routes."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncGenerator
from functools import cache
from pathlib import Path
from typing import Annotated, Any

from advanced_alchemy.exceptions import IntegrityError as RepositoryIntegrityError
from jinja2 import Environment, FileSystemLoader
from litestar import Request, Response
from litestar.connection import ASGIConnection
from litestar.params import Parameter
from litestar.status_codes import HTTP_303_SEE_OTHER
from litestar.template.base import csrf_token
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from neozen.admin.auth import (
    base_path,
    get_current_admin,
)
from neozen.admin.config import AdminConfig
from neozen.admin.services import AdminService
from neozen.core.exceptions import NeoZenException
from neozen.core.groups.service import GroupError
from neozen.ext.litestar.rate_limit import get_client_ip
from neozen.storage import DoesNotExist

TEMPLATES_DIR = Path(__file__).parent / "templates"
# Built from frontend/ by `make assets`, and shipped in the package.
STATIC_DIR = Path(__file__).parent / "static"


@cache
def asset_version() -> str:
    """A digest of the built assets: their URLs change when they do."""
    digest = hashlib.sha256()
    for path in sorted(STATIC_DIR.iterdir()):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def get_templates(config: AdminConfig) -> Environment:
    """Create Jinja2 environment with component macros."""
    templates_dir = config.templates_dir or TEMPLATES_DIR
    env = Environment(loader=FileSystemLoader(str(templates_dir)), autoescape=True)
    return env


def render_template(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
) -> Response:
    """Render a Jinja2 template."""
    templates: Environment = request.app.state.templates
    ctx = context or {}
    ctx["messages"] = request.session.pop("messages", [])
    ctx["request"] = request
    ctx["current_admin"] = get_current_admin(request)
    ctx["csrf_token"] = csrf_token({"request": request})
    ctx["root"] = base_path(request)
    ctx["asset_version"] = asset_version()
    content = templates.get_template(template_name).render(**ctx)
    return Response(content=content, status_code=status_code, media_type="text/html")


def flash(request: Request, message: str, category: str = "info") -> None:
    """Add a flash message to the session."""
    messages = request.session.get("messages", [])
    messages.append((category, message))
    request.session["messages"] = messages


def redirect(connection: ASGIConnection[Any, Any, Any, Any], path: str) -> Response:
    """A redirect to one of the console's pages, `path` from its root."""
    return Response(
        content=None,
        status_code=HTTP_303_SEE_OTHER,
        headers={"Location": base_path(connection) + path},
    )


async def get_admin_service(request: Request) -> AsyncGenerator[AdminService, None]:
    """Get admin service with database session."""
    session_factory: async_sessionmaker = request.app.state.session_factory
    async with session_factory() as session:
        config = request.app.state.config
        yield AdminService(  # ruff: ignore[yield-in-context-manager-in-async-generator]  # ken: a Litestar dependency; Litestar runs it to the end after the response
            session,
            resources_in=config.resources_in,
            require_role=config.require_role,
        )


# Failures an admin action can expect; anything else is a bug and propagates.
# Duplicates arrive as Advanced Alchemy's error from repositories, and as
# SQLAlchemy's from a commit.
_CONFLICT_ERRORS = (RepositoryIntegrityError, IntegrityError)
ADMIN_ERRORS = (
    DoesNotExist,
    *_CONFLICT_ERRORS,
    NeoZenException,
    GroupError,
    ValueError,
)


def describe_error(error: Exception) -> str:
    """A message for the admin, without database details."""
    if isinstance(error, DoesNotExist):
        return "not found."
    if isinstance(error, _CONFLICT_ERRORS):
        return "it conflicts with an existing record (duplicate name or email?)."
    return str(error)  # NeoZen and validation errors are written for users


# Pagination query parameters: Litestar answers 400 to anything else.
Page = Annotated[int, Parameter(ge=1)]
PerPage = Annotated[int, Parameter(ge=1, le=200)]


async def commit_audited(
    request: Request,
    service: AdminService,
    *,
    subject_id: str | None = None,
    **details: Any,
) -> None:
    """Commit an admin action, with an audit entry naming it and its target.

    The action is the route's name (``admin_delete_user``, say); the
    details are the route's path parameters, plus `details`: what the
    action acted on that the URL doesn't say (the role granted, the user
    created). `subject_id` names the user acted on, when the path doesn't.
    """
    await record_audited(request, service, subject_id=subject_id, **details)
    await service.commit()


async def record_audited(
    request: Request,
    service: AdminService,
    *,
    subject_id: str | None = None,
    **details: Any,
) -> None:
    """The audit entry of `commit_audited`, without the commit."""
    admin = get_current_admin(request)
    # The auth middleware lets no one else reach an audited route.
    assert admin is not None
    params = {k: str(v) for k, v in request.path_params.items()}
    await service.record_admin_action(
        action=f"admin_{request.route_handler.handler_name}",
        actor_id=admin.id,
        subject_id=subject_id or params.get("user_id") or params.get("subject_id"),
        ip_address=get_client_ip(request.scope),
        details=params | {k: str(v) for k, v in details.items()},
    )
