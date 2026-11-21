"""`neozen client`: OAuth clients, stored in NeoZen's database."""

from __future__ import annotations

import re

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.commands.client import _service
from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.core.oauth.exceptions import OAuthError

from .conftest import run_json


def _create(
    capsys: pytest.CaptureFixture[str], *options: str
) -> tuple[str, str | None]:
    """Create a client; its id and secret, as printed."""
    capsys.readouterr()
    assert (
        main([
            "client",
            "create",
            "-n",
            "app",
            "-r",
            "https://app.example/cb",
            *options,
        ])
        == 0
    )
    out = capsys.readouterr().out
    client_id = re.search(r"Client ID:\s+(\S+)", out)
    secret = re.search(r"Client Secret:\s+(\S+)", out)
    assert client_id is not None
    return client_id[1], secret[1] if secret else None


def _authenticates(client_id: str, secret: str) -> bool:
    async def check(session: AsyncSession) -> bool:
        try:
            await _service(session).authenticate_client(client_id, secret)
        except OAuthError:  # a wrong secret, or an inactive client
            return False
        return True

    return in_session(check)


def test_a_confidential_client_is_stored_with_its_secret(
    capsys: pytest.CaptureFixture[str],
) -> None:
    client_id, secret = _create(capsys, "-c", "-s", "openid", "-s", "email")

    [client] = run_json(capsys, "client", "list")["clients"]

    assert client == {
        "client_id": client_id,
        "name": "app",
        "type": "confidential",
        "redirect_uris": ["https://app.example/cb"],
        "allowed_scopes": ["openid", "email"],
        "grant_types": ["authorization_code", "refresh_token"],
        "is_active": True,
        "backchannel_logout_uri": None,
    }
    assert secret is not None
    assert _authenticates(client_id, secret)


def test_a_client_can_receive_logout_tokens(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _create(capsys, "-c", "--backchannel-logout-uri", "https://app.example/logout")

    [client] = run_json(capsys, "client", "list")["clients"]

    assert client["backchannel_logout_uri"] == "https://app.example/logout"


def test_a_back_channel_uri_with_a_fragment_is_refused(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main([
        "client",
        "create",
        "-n",
        "app",
        "-c",
        "--backchannel-logout-uri",
        "https://app.example/logout#x",
    ])

    assert code == 1
    assert "backchannel_logout_uri" in capsys.readouterr().err


def test_a_public_client_has_no_secret(capsys: pytest.CaptureFixture[str]) -> None:
    client_id, secret = _create(capsys)

    assert secret is None
    [client] = run_json(capsys, "client", "list")["clients"]
    assert client["type"] == "public"
    assert main(["client", "rotate-secret", client_id]) == 1


def test_rotating_replaces_the_secret(capsys: pytest.CaptureFixture[str]) -> None:
    client_id, old = _create(capsys, "-c")
    assert old is not None

    assert main(["client", "rotate-secret", client_id]) == 0
    new = re.search(r"New Secret:\s+(\S+)", capsys.readouterr().out)

    assert new is not None
    assert _authenticates(client_id, new[1])
    assert not _authenticates(client_id, old)


def test_deactivate_and_activate(capsys: pytest.CaptureFixture[str]) -> None:
    client_id, secret = _create(capsys, "-c")
    assert secret is not None

    assert main(["client", "deactivate", client_id]) == 0
    assert not run_json(capsys, "client", "list")["clients"][0]["is_active"]
    assert not _authenticates(client_id, secret)

    assert main(["client", "activate", client_id]) == 0
    assert _authenticates(client_id, secret)


def test_show(capsys: pytest.CaptureFixture[str]) -> None:
    client_id, _ = _create(capsys)

    assert main(["client", "show", client_id]) == 0
    out = capsys.readouterr().out
    assert client_id in out
    assert "https://app.example/cb" in out


def test_an_unknown_client_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    for command in ("show", "rotate-secret", "deactivate", "activate"):
        assert main(["client", command, "nope"]) == 1
    assert capsys.readouterr().err.count("Error: ") == 4


def test_the_table(capsys: pytest.CaptureFixture[str]) -> None:
    main(["client", "list"])
    assert "(No clients found)" in capsys.readouterr().out
    client_id, _ = _create(capsys)

    main(["client", "list"])

    out = capsys.readouterr().out
    assert client_id in out
    assert "Total: 1 client(s)" in out


async def _failing_commit(self: AsyncSession) -> None:
    raise OperationalError(statement="COMMIT", params=None, orig=OSError(28))


@pytest.mark.parametrize(
    "command", [["client", "create", "-n", "app", "-c"], ["client", "rotate-secret"]]
)
def test_no_secret_is_shown_unless_it_was_stored(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    command: list[str],
) -> None:
    client_id, _ = _create(capsys, "-c")
    if command[1] == "rotate-secret":
        command = [*command, client_id]
    monkeypatch.setattr(AsyncSession, "commit", _failing_commit)

    assert main(command) == 1

    out = capsys.readouterr().out
    assert "Secret" not in out
    assert "no longer works" not in out
