"""`neozen config`, run in an empty working directory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from neozen.cli.main import main

SECRET = "a-real-secret-of-at-least-thirty-two-characters"

pytestmark = pytest.mark.usefixtures("no_secret")


@pytest.fixture
def no_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NEOZEN_SECRET_KEY", raising=False)


def test_init_writes_a_file_it_wont_overwrite_unasked(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["config", "path"]) == 0
    assert "No configuration file found" in capsys.readouterr().out

    assert main(["config", "init"]) == 0
    assert main(["config", "init"]) == 1
    assert "--force" in capsys.readouterr().err
    assert main(["config", "init", "--force"]) == 0

    main(["config", "path"])
    assert capsys.readouterr().out.strip().endswith("neozen.toml")


@pytest.mark.parametrize("variant", [[], ["--minimal"]])
def test_the_template_validates_once_the_secret_is_set(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    variant: list[str],
) -> None:
    main(["config", "init", *variant])

    assert main(["config", "validate"]) == 1
    assert "secret_key" in capsys.readouterr().err
    assert main(["config", "validate", "--skip-secret"]) == 0
    capsys.readouterr()

    monkeypatch.setenv("NEOZEN_SECRET_KEY", SECRET)
    assert main(["config", "validate"]) == 0
    assert "Configuration is valid!" in capsys.readouterr().out


def test_show_masks_the_secret_unless_asked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["config", "init"])
    monkeypatch.setenv("NEOZEN_SECRET_KEY", SECRET)
    capsys.readouterr()

    main(["config", "show", "--section", "security"])
    masked = json.loads(capsys.readouterr().out)
    main(["config", "show", "--section", "security", "--show-secrets"])
    shown = json.loads(capsys.readouterr().out)

    assert masked["security"]["secret_key"] == "***MASKED***"
    assert shown["security"]["secret_key"] == SECRET


def test_show_names_the_sections_when_one_is_unknown(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["config", "show", "--section", "nope"]) == 1
    assert "Available sections: " in capsys.readouterr().err


def test_an_invalid_value_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "bad.toml"
    config.write_text('[session]\ncookie_samesite = "sometimes"\n')

    assert main(["config", "validate", "-c", str(config), "--skip-secret"]) == 1
    assert "cookie_samesite" in capsys.readouterr().err
