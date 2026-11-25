"""Nox configuration for NeoZen."""

from __future__ import annotations

import nox

PYTHON_VERSIONS = ["3.12", "3.13", "3.14", "3.15"]
DEFAULT_PYTHON = "3.12"

nox.options.default_venv_backend = "uv"
nox.options.reuse_existing_virtualenvs = True
nox.options.sessions = ["check", "test"]


@nox.session(python=PYTHON_VERSIONS)
def test(session: nox.Session) -> None:
    """Run the test suite."""
    session.run("uv", "sync", "-q", "--active", external=True)
    session.run("make", "test", *session.posargs, external=True)


@nox.session(python=DEFAULT_PYTHON)
def check(session: nox.Session) -> None:
    """Run all checks (lint, typecheck, tests)."""
    session.run("uv", "sync", "-q", "--active", external=True)
    session.run("make", "lint", *session.posargs, external=True)
