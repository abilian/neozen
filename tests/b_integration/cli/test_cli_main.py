"""How `neozen` dispatches, and reports errors."""

from __future__ import annotations

import pytest

from neozen.cli.main import main


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "Available commands" in capsys.readouterr().out


def test_a_command_without_subcommand_prints_its_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A usage error, as an unknown command: a script must not read it as done.
    assert main(["role"]) == 2
    assert "show-subject" in capsys.readouterr().out


def test_an_unknown_command_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as exit_:
        main(["frobnicate"])
    assert exit_.value.code == 2


def test_a_failing_command_reports_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["role", "delete", "no-such-role"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: ")
    assert "no-such-role" in err
