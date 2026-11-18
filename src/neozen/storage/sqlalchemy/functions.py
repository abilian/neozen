"""SQL functions written differently from one database to another."""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import Date
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.compiler import SQLCompiler
from sqlalchemy.sql.functions import FunctionElement


class utc_date(FunctionElement[dt.date]):  # ruff: ignore[invalid-class-name]  # used like func.date
    """The UTC day of a timestamp: ``utc_date(AuditLog.timestamp)``."""

    type = Date()
    inherit_cache = True


@compiles(utc_date)
def _utc_date(element: utc_date, compiler: SQLCompiler, **kw: Any) -> str:
    return f"date({compiler.process(element.clauses, **kw)})"


@compiles(utc_date, "postgresql")
def _utc_date_postgresql(element: utc_date, compiler: SQLCompiler, **kw: Any) -> str:
    # date() alone would take the server's time zone.
    return f"date(timezone('UTC', {compiler.process(element.clauses, **kw)}))"


__all__ = ["utc_date"]
