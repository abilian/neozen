"""`neozen token`: issue, list and revoke a person's API tokens."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.core.api_tokens import ApiTokenRevokedError
from neozen.storage.sqlalchemy import Subject, api_token_service

from .conftest import run_json


@pytest.fixture(autouse=True)  # ruff: ignore[pytest-fixture-autouse]  # ken: every test needs Ann
def ann() -> None:
    async def make(session: AsyncSession) -> None:
        session.add(Subject(id="ann", email="ann@example.com"))

    in_session(make)


def _issue(capsys: pytest.CaptureFixture[str], *more: str) -> str:
    capsys.readouterr()
    assert (
        main(["token", "issue", "-s", "ann", "-n", "cron", "--prefix", "nzt_", *more])
        == 0
    )
    return capsys.readouterr().out.strip()


def test_a_token_issued_works_until_revoked(capsys: pytest.CaptureFixture[str]) -> None:
    secret = _issue(capsys, "--scope", "reports:read", "--expires-in", "30")

    [listed] = run_json(capsys, "token", "list", "-s", "ann")
    assert secret.startswith("nzt_")
    assert listed["hint"] == secret[:10]
    assert listed["scopes"] == ["reports:read"]
    assert listed["expires_at"] is not None

    assert main(["token", "revoke", listed["id"]]) == 0

    async def validate(session: AsyncSession) -> None:
        await api_token_service(session).validate(secret)

    with pytest.raises(ApiTokenRevokedError):
        in_session(validate)
    assert run_json(capsys, "token", "list") == []


def test_without_an_expiry_it_never_expires(capsys: pytest.CaptureFixture[str]) -> None:
    _issue(capsys)

    [listed] = run_json(capsys, "token", "list")

    assert listed["expires_at"] is None
    assert main(["token", "list"]) == 0
    assert "cron" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [
        ["token", "issue", "-s", "nobody", "-n", "cron", "--prefix", "nzt_"],
        ["token", "issue", "-s", "ann", "-n", "cron", "--prefix", ""],
        ["token", "revoke", "no-such-token"],
    ],
    ids=["unknown subject", "empty prefix", "unknown token"],
)
def test_what_it_refuses(capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    assert main(args) == 1

    assert capsys.readouterr().out == ""
    assert run_json(capsys, "token", "list") == []
