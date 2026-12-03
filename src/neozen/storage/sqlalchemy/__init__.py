"""SQLAlchemy storage backend for NeoZen.

This package provides SQLAlchemy 2.0 async storage implementation
using Advanced-Alchemy repositories.

The re-exports below are resolved lazily (PEP 562), so importing one
submodule (for instance `oauth_models`) registers only that module's
tables in `Base.metadata`, not NeoZen's whole schema.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from neozen.storage.sqlalchemy.base import Base, create_engine

if TYPE_CHECKING:
    from neozen.storage.sqlalchemy.factories import (
        ActiveSubjects,
        ApiTokenServiceFactory,
        OAuthTokenRevokerFactory,
        RoleServiceFactory,
        SessionServiceFactory,
        api_token_service,
        create_subject_loader,
        end_api_tokens,
        end_oauth_tokens,
        get_subject_roles,
        invitation_service,
        organization_service,
        request_sessions,
        request_transaction,
        role_service,
        session_service,
    )
    from neozen.storage.sqlalchemy.filters import permitted
    from neozen.storage.sqlalchemy.models import (
        EmailVerificationToken,
        Session,
        Subject,
    )
    from neozen.storage.sqlalchemy.provider import SQLAlchemyProvider
    from neozen.storage.sqlalchemy.repositories import (
        EmailVerificationTokenRepository,
        NeoZenRepository,
        SessionRepository,
        SubjectRepository,
    )

_LAZY = {  # ruff: ignore[non-empty-init-module]  lazy re-exports, see module docstring
    "ActiveSubjects": "factories",
    "ApiTokenServiceFactory": "factories",
    "OAuthTokenRevokerFactory": "factories",
    "RoleServiceFactory": "factories",
    "SessionServiceFactory": "factories",
    "api_token_service": "factories",
    "create_subject_loader": "factories",
    "end_api_tokens": "factories",
    "end_oauth_tokens": "factories",
    "get_subject_roles": "factories",
    "invitation_service": "factories",
    "organization_service": "factories",
    "request_sessions": "factories",
    "request_transaction": "factories",
    "role_service": "factories",
    "session_service": "factories",
    "EmailVerificationToken": "models",
    "Session": "models",
    "Subject": "models",
    "permitted": "filters",
    "SQLAlchemyProvider": "provider",
    "EmailVerificationTokenRepository": "repositories",
    "NeoZenRepository": "repositories",
    "SessionRepository": "repositories",
    "SubjectRepository": "repositories",
}


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        msg = f"module {__name__!r} has no attribute {name!r}"
        raise AttributeError(msg)
    return getattr(importlib.import_module(f"{__name__}.{module}"), name)


__all__ = [
    "ActiveSubjects",
    "ApiTokenServiceFactory",
    "OAuthTokenRevokerFactory",
    "Base",
    "EmailVerificationToken",
    "EmailVerificationTokenRepository",
    "NeoZenRepository",
    "RoleServiceFactory",
    "request_sessions",
    "request_transaction",
    "role_service",
    "session_service",
    "SQLAlchemyProvider",
    "permitted",
    "Session",
    "SessionRepository",
    "SessionServiceFactory",
    "Subject",
    "SubjectRepository",
    "api_token_service",
    "create_engine",
    "create_subject_loader",
    "end_api_tokens",
    "end_oauth_tokens",
    "get_subject_roles",
    "invitation_service",
    "organization_service",
]
