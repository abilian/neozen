"""`neozen subject`."""

from __future__ import annotations

import pytest

from neozen.cli.main import main

from .conftest import run_json


def test_create_then_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["subject", "create", "-e", "Alice@Example.com", "-p", "pw", "-u", "Al"])
        == 0
    )
    assert "Subject created successfully!" in capsys.readouterr().out

    [alice] = run_json(capsys, "subject", "list")["subjects"]

    assert (alice["email"], alice["username"]) == ("alice@example.com", "al")
    assert alice["is_active"]
    assert not alice["is_verified"]


@pytest.mark.parametrize(
    ("second", "message"),
    [
        (["-e", "ALICE@example.com"], "already registered"),
        (["-e", "bob@example.com", "-u", "AL"], "already taken"),
    ],
)
def test_a_taken_email_or_username_is_refused(
    capsys: pytest.CaptureFixture[str], second: list[str], message: str
) -> None:
    main(["subject", "create", "-e", "alice@example.com", "-p", "pw", "-u", "al"])

    assert main(["subject", "create", *second, "-p", "pw"]) == 1
    assert message in capsys.readouterr().out
    assert len(run_json(capsys, "subject", "list")["subjects"]) == 1


def test_an_address_without_at_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["subject", "create", "-e", "alice", "-p", "pw"]) == 1
    assert "Invalid email" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("typed", "status"), [(["pw", "pw"], 0), (["pw", "typo"], 1), (["", ""], 1)]
)
def test_the_password_is_prompted_twice(
    monkeypatch: pytest.MonkeyPatch, typed: list[str], status: int
) -> None:
    answers = iter(typed)
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))

    assert main(["subject", "create", "-e", "alice@example.com"]) == status


def test_the_table_lists_every_subject(capsys: pytest.CaptureFixture[str]) -> None:
    main(["subject", "list"])
    assert "(No subjects found)" in capsys.readouterr().out

    main(["subject", "create", "-e", "alice@example.com", "-p", "pw"])
    main(["subject", "list"])

    out = capsys.readouterr().out
    assert "alice@example.com" in out
    assert "Total: 1 subject(s)" in out
