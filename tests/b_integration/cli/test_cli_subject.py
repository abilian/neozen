"""`neozen subject`."""

from __future__ import annotations

import io

import pytest

from neozen.cli.main import main

from .conftest import run_json

PASSWORD = "Correct-Horse-9"


@pytest.fixture
def create(monkeypatch: pytest.MonkeyPatch):
    """`neozen subject create ... --password-stdin`, the password piped in."""

    def run(*args: str, password: str = PASSWORD) -> int:
        monkeypatch.setattr("sys.stdin", io.StringIO(f"{password}\n"))
        return main(["subject", "create", *args, "--password-stdin"])

    return run


def test_create_then_list(capsys: pytest.CaptureFixture[str], create) -> None:
    assert create("-e", "Alice@Example.com", "-u", "Al") == 0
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
    capsys: pytest.CaptureFixture[str], create, second: list[str], message: str
) -> None:
    create("-e", "alice@example.com", "-u", "al")

    assert create(*second) == 1
    assert message in capsys.readouterr().err
    assert len(run_json(capsys, "subject", "list")["subjects"]) == 1


def test_an_address_without_at_is_refused(
    capsys: pytest.CaptureFixture[str], create
) -> None:
    assert create("-e", "alice") == 1
    assert "Invalid email" in capsys.readouterr().err


def test_a_weak_password_is_refused(capsys: pytest.CaptureFixture[str], create) -> None:
    assert create("-e", "alice@example.com", password="pw") == 1
    assert "at least 8 characters" in capsys.readouterr().err


def test_a_password_in_the_command_line_is_refused(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """It would show in the shell history and in `ps`."""
    assert main(["subject", "create", "-e", "alice@example.com", "-p", PASSWORD]) == 2
    assert "--password-stdin" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("typed", "status"),
    [([PASSWORD, PASSWORD], 0), ([PASSWORD, "typo"], 1), (["", ""], 1)],
)
def test_the_password_is_prompted_twice(
    monkeypatch: pytest.MonkeyPatch, typed: list[str], status: int
) -> None:
    answers = iter(typed)
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))

    assert main(["subject", "create", "-e", "alice@example.com"]) == status


def test_the_table_lists_every_subject(
    capsys: pytest.CaptureFixture[str], create
) -> None:
    main(["subject", "list"])
    assert "(No subjects found)" in capsys.readouterr().out

    create("-e", "alice@example.com")
    main(["subject", "list"])

    out = capsys.readouterr().out
    assert "alice@example.com" in out
    assert "Total: 1 subject(s)" in out
