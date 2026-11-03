"""`neozen serve`, with uvicorn replaced by a stub that records its call."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from litestar import Litestar

from neozen.cli.main import main

from .conftest import run_json


@pytest.fixture
def served(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> list[tuple[Any, dict[str, Any]]]:
    calls: list[tuple[Any, dict[str, Any]]] = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setenv("NEOZEN_SESSION_DIR", str(tmp_path / "sessions"))
    monkeypatch.setenv("NEOZEN_SECRET_KEY", "s" * 32)
    # `serve` sets this for its workers. Set first, so monkeypatch restores it:
    # delenv alone records nothing when the variable is absent.
    monkeypatch.setenv("NEOZEN_BOOTSTRAP_ADMIN", "true")
    monkeypatch.delenv("NEOZEN_BOOTSTRAP_ADMIN")
    return calls


def test_one_worker_serves_the_app_itself(
    served: list[tuple[Any, dict[str, Any]]],
) -> None:
    assert main(["serve", "--host", "127.0.0.1", "--port", "9000"]) == 0

    [(app, options)] = served
    assert isinstance(app, Litestar)
    assert options == {"host": "127.0.0.1", "port": 9000, "log_level": "info"}


def test_several_workers_get_a_factory_and_one_first_run_setup(
    served: list[tuple[Any, dict[str, Any]]], capsys: pytest.CaptureFixture[str]
) -> None:
    """uvicorn refuses workers for an app object; the setup must not race."""
    assert main(["serve", "--workers", "3", "--log-level", "debug"]) == 0

    [(app, options)] = served
    assert app == "neozen.serve.app:build_serve_app"
    assert options["factory"] is True
    assert options["workers"] == 3
    assert options["log_level"] == "debug"
    assert os.environ["NEOZEN_BOOTSTRAP_ADMIN"] == "false"  # done, for the workers
    assert capsys.readouterr().out.count("email:    admin@localhost") == 1
    [admin] = run_json(capsys, "subject", "list")["subjects"]
    assert admin["email"] == "admin@localhost"


def test_no_bootstrap_creates_no_admin(
    served: list[tuple[Any, dict[str, Any]]], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["serve", "--workers", "2", "--no-bootstrap"]) == 0

    assert run_json(capsys, "subject", "list")["subjects"] == []
