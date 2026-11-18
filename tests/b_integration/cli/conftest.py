"""Every CLI test gets its own SQLite database and working directory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from neozen.cli.main import main


@pytest.fixture(autouse=True)  # ruff: ignore[pytest-fixture-autouse]  # ken: a CLI test that forgot it would write to the developer's database
def database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db = tmp_path / "neozen.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NEOZEN_DATABASE_URL", f"sqlite+aiosqlite:///{db}")
    return db


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> dict:
    """Run a command with `--format json` and parse what it printed."""
    capsys.readouterr()
    assert main([*args, "--format", "json"]) == 0
    return json.loads(capsys.readouterr().out)
