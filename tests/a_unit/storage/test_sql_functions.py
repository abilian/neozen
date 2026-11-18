"""`utc_date` takes the UTC day on every database."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Dialect

from neozen.storage.sqlalchemy.functions import utc_date
from neozen.storage.sqlalchemy.security_models import AuditLog


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        (sqlite.dialect(), "date(audit_logs.timestamp)"),
        # date() alone would take the server's time zone
        (postgresql.dialect(), "date(timezone('UTC', audit_logs.timestamp))"),
    ],
    ids=["sqlite", "postgresql"],
)
def test_utc_date_compiles(dialect: Dialect, sql: str) -> None:
    compiled = str(select(utc_date(AuditLog.timestamp)).compile(dialect=dialect))
    assert sql in compiled
