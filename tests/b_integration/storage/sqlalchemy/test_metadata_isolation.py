"""NeoZen's models must not leak into a host application's metadata (N1).

Each check runs in a fresh interpreter: the test session has already
imported every NeoZen model, so only a clean process shows what a
single import registers.
"""

from __future__ import annotations

import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
import textwrap

OAUTH_TABLES = {
    "oauth_clients",
    "oauth_grants",
    "oauth_authorization_codes",
    "oauth_access_tokens",
    "oauth_refresh_tokens",
}


def _run(code: str) -> str:
    result = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_oauth_models_leave_host_metadata_empty() -> None:
    out = _run(
        """
        from advanced_alchemy.base import BigIntAuditBase, orm_registry
        from sqlalchemy.orm import DeclarativeBase

        class HostBase(DeclarativeBase):
            pass

        from neozen.storage.sqlalchemy.oauth_models import OAuthClient

        assert not HostBase.metadata.tables, HostBase.metadata.tables
        assert not orm_registry.metadata.tables, orm_registry.metadata.tables
        assert not BigIntAuditBase.metadata.tables, BigIntAuditBase.metadata.tables
        print(",".join(sorted(OAuthClient.metadata.tables)))
        """
    )
    assert set(out.split(",")) == OAUTH_TABLES


def test_package_import_registers_nothing() -> None:
    out = _run(
        """
        import neozen.storage.sqlalchemy as pkg
        print(len(pkg.Base.metadata.tables))
        """
    )
    assert out == "0"


def test_package_reexports_still_resolve() -> None:
    from neozen.storage.sqlalchemy import Subject, SubjectRepository
    from neozen.storage.sqlalchemy.base import Base

    assert Subject.metadata is Base.metadata
    assert SubjectRepository.model_type is Subject
