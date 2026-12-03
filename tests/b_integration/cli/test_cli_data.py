"""Integration tests for CLI data commands (dump, restore, populate)."""

from __future__ import annotations

import argparse
import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import anyio
import pytest
from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.commands import data
from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.core.authz.models import ScopeType
from neozen.storage.sqlalchemy.models import (
    BackupCode,
    Group,
    GroupMembership,
    GroupRoleAssignment,
    Role,
    RoleAssignment,
    Subject,
    WebAuthnCredential,
)
from neozen.storage.sqlalchemy.oauth_models import OAuthClient
from tests.database import empty_database_url


def make_args(**kwargs: object) -> argparse.Namespace:
    """Build an argparse-like namespace."""
    return argparse.Namespace(**kwargs)


class TestPopulate:
    def test_populate_custom_count(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["data", "populate", "--count", "5", "--yes"]) == 0
        assert "Created 5 test users" in capsys.readouterr().out

    @pytest.mark.parametrize(("answer", "status"), [("y", 0), ("", 1), ("n", 1)])
    def test_it_asks_first(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str, status: int
    ) -> None:
        """Accounts with a known password: not in a database by mistake."""
        monkeypatch.setattr("builtins.input", lambda _prompt: answer)

        assert main(["data", "populate", "--count", "2"]) == status
        assert len(_dump(tmp_path, "dump.json")["tables"]["subjects"]) == 2 * (
            status == 0
        )


HASH = PasswordHash.recommended().hash("pw")


def _dump(tmp_path: Path, name: str) -> dict:
    path = tmp_path / name
    assert main(["data", "dump", "--output", str(path)]) == 0
    return json.loads(path.read_text())


def _use_an_empty_database(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Another SQLite file, or the test server emptied."""
    (tmp_path / "fresh").mkdir()
    url = anyio.run(empty_database_url, tmp_path / "fresh")
    monkeypatch.setenv("NEOZEN_DATABASE_URL", url)


async def _seed(session: AsyncSession) -> None:
    """One of everything a backup must not lose."""
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    session.add_all([
        Subject(
            id="s1",
            email="s1@example.com",
            hashed_password=HASH,
            totp_secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            totp_enabled=True,
            totp_last_counter=42,
            created_at=now,
        ),
        Role(id="r1", name="editor", permissions="post:edit", created_at=now),
    ])
    await session.flush()  # no relationships: the ORM can't order the inserts
    session.add_all([
        BackupCode(id="b1", subject_id="s1", code_hash="h", created_at=now),
        WebAuthnCredential(
            id="w1",
            subject_id="s1",
            credential_id="cred",
            public_key="key",
            name="laptop",
            created_at=now,
        ),
        OAuthClient(
            client_id="app",
            client_name="App",
            client_type="public",
            redirect_uris="[]",
            allowed_scopes="openid",
            allowed_grant_types="authorization_code",
            token_endpoint_auth_method="none",
        ),
        Group(id="g1", name="eng", created_by="s1", created_at=now),
    ])
    await session.flush()
    session.add_all([
        RoleAssignment(
            id="a1",
            subject_id="s1",
            role_id="r1",
            scope_type=ScopeType.RESOURCE,
            scope_id="t1",
            granted_at=now,
        ),
        GroupMembership(id="m1", group_id="g1", subject_id="s1", joined_at=now),
        GroupRoleAssignment(id="ga1", group_id="g1", role_id="r1", granted_at=now),
    ])


def test_a_restore_brings_back_every_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It used to keep 3 tables of 26, and lose passkeys, MFA and dates."""
    in_session(_seed)
    original = _dump(tmp_path, "dump.json")

    _use_an_empty_database(monkeypatch, tmp_path)
    assert main(["data", "restore", "--input", str(tmp_path / "dump.json")]) == 0
    restored = _dump(tmp_path, "again.json")

    assert restored["tables"] == original["tables"]
    for table in ("backup_codes", "webauthn_credentials", "oauth_clients", "groups"):
        assert len(original["tables"][table]) == 1, table


def test_restoring_twice_adds_nothing(tmp_path: Path) -> None:
    in_session(_seed)
    before = _dump(tmp_path, "dump.json")

    assert main(["data", "restore", "--input", str(tmp_path / "dump.json")]) == 0

    assert _dump(tmp_path, "again.json")["tables"] == before["tables"]


def test_a_version_1_dump_still_restores(tmp_path: Path) -> None:
    dump_file = tmp_path / "v1.json"
    subject = {"id": "s1", "email": "s1@example.com", "is_active": True}
    subject |= {"is_verified": False, "totp_enabled": False}
    subject["created_at"] = "2026-01-02T03:04:05+00:00"
    assignment: dict[str, str | None] = {
        "id": "a1",
        "subject_id": "s1",
        "role_id": "r1",
    }
    assignment |= {"scope_type": "global", "scope_id": None}
    assignment["granted_at"] = "2026-01-02T03:04:05+00:00"
    dump_file.write_text(
        json.dumps({
            "version": 1,
            "subjects": [subject],
            "roles": [{"id": "r1", "name": "editor", "permissions": "post:edit"}],
            "role_assignments": [assignment],
        })
    )

    assert main(["data", "restore", "--input", str(dump_file)]) == 0

    tables = _dump(tmp_path, "dump.json")["tables"]
    assert [s["email"] for s in tables["subjects"]] == ["s1@example.com"]
    assert tables["role_assignments"][0]["scope_type"] == "global"


def test_roles_of_groups_dumped_by_0_13_come_back_expired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """They gave nothing then: restored as they were, they would."""
    in_session(_seed)
    dumped = _dump(tmp_path, "dump.json")
    for row in dumped["tables"]["group_role_assignments"]:
        for column in ("scope_type", "scope_id", "resource_type", "expires_at"):
            del row[column]
    (tmp_path / "0.13.json").write_text(json.dumps(dumped))
    restored_at = datetime.now(UTC)

    _use_an_empty_database(monkeypatch, tmp_path)
    assert main(["data", "restore", "--input", str(tmp_path / "0.13.json")]) == 0

    assert "1 roles of groups from before 0.14 restored expired" in (
        capsys.readouterr().out
    )
    [role] = _dump(tmp_path, "again.json")["tables"]["group_role_assignments"]
    assert role["scope_type"] == "global"
    assert restored_at <= datetime.fromisoformat(role["expires_at"])


def test_a_dump_of_0_14_restores_without_what_went(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Its owners and admins come back as members, its plans don't; roles in a
    team scope stop it."""
    in_session(_seed)
    dumped = _dump(tmp_path, "dump.json")
    tables = dumped["tables"]
    tables["group_memberships"][0]["role"] = "owner"
    tables["groups"][0]["parent_id"] = None
    when = tables["groups"][0]["created_at"]
    tables["organizations"] = [
        {"id": "o1", "name": "Agency", "slug": "agency", "is_active": True}
        | {"settings_json": "{}", "plan": "pro"}
        | {"created_at": when, "updated_at": when}
    ]
    (tmp_path / "0.14.json").write_text(json.dumps(dumped))
    tables["role_assignments"][0]["scope_type"] = "team"
    (tmp_path / "teams.json").write_text(json.dumps(dumped))
    tables["role_assignments"][0]["scope_type"] = "resource"
    tables["invitation_grants"] = [{"id": "ig1", "scope_type": "team"}]
    (tmp_path / "offered.json").write_text(json.dumps(dumped))

    _use_an_empty_database(monkeypatch, tmp_path)
    assert main(["data", "restore", "--input", str(tmp_path / "teams.json")]) == 1
    assert "1 roles are in a team scope" in capsys.readouterr().err
    assert main(["data", "restore", "--input", str(tmp_path / "offered.json")]) == 1
    assert "1 roles are in a team scope" in capsys.readouterr().err
    assert _dump(tmp_path, "empty.json")["tables"]["subjects"] == []
    assert main(["data", "restore", "--input", str(tmp_path / "0.14.json")]) == 0

    restored = _dump(tmp_path, "again.json")["tables"]
    [membership] = restored["group_memberships"]
    assert "role" not in membership
    assert membership["subject_id"] == "s1"
    assert [(o["id"], "plan" in o) for o in restored["organizations"]] == [
        ("o1", False)
    ]


class TestRestoreRefuses:
    def test_a_missing_file(self, tmp_path: Path) -> None:
        assert data.restore(make_args(input=str(tmp_path / "nope.json"))) == 1

    def test_invalid_json(self, tmp_path: Path) -> None:
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("not json")
        assert data.restore(make_args(input=str(bad_file))) == 1

    def test_an_unknown_version(self, tmp_path: Path) -> None:
        bad_file = tmp_path / "v999.json"
        bad_file.write_text(json.dumps({"version": 999, "subjects": []}))
        assert data.restore(make_args(input=str(bad_file))) == 1


def test_the_dump_is_private(tmp_path: Path) -> None:
    """Password hashes and TOTP seeds: for the owner's eyes only."""
    in_session(_seed)
    tables = _dump(tmp_path, "dump.json")["tables"]

    assert stat.S_IMODE((tmp_path / "dump.json").stat().st_mode) == 0o600
    assert tables["subjects"][0]["totp_secret"] == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def test_dumped_times_carry_their_zone(tmp_path: Path) -> None:
    """SQLite gives them back naive: a restore on PostgreSQL would read them
    as the server's local time."""
    in_session(_seed)
    subject = _dump(tmp_path, "dump.json")["tables"]["subjects"][0]

    assert datetime.fromisoformat(subject["created_at"]).tzinfo is not None


@pytest.mark.parametrize(
    ("field", "value"),
    [("hashed_password", "plaintext"), ("totp_secret", "not-base32!")],
)
def test_a_restore_refuses_secrets_neozen_cant_use(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str, value: str
) -> None:
    """The CSV import checked them; a restore stored them as they came."""
    dump_file = tmp_path / "bad.json"
    subject = {"id": "s1", "email": "s1@example.com", "is_active": True}
    subject |= {"is_verified": False, "totp_enabled": False, field: value}
    subject["created_at"] = subject["updated_at"] = "2026-01-02T03:04:05+00:00"
    dump_file.write_text(json.dumps({"version": 2, "tables": {"subjects": [subject]}}))

    assert main(["data", "restore", "--input", str(dump_file)]) == 1
    assert f"s1: {field}" in capsys.readouterr().err
    assert _dump(tmp_path, "after.json")["tables"]["subjects"] == []
