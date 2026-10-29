"""Tests for the file-backed OIDC signing key manager (N3)."""

from __future__ import annotations

import os
import stat
import time
from datetime import timedelta
from pathlib import Path

import jwt
import pytest

from neozen.core.oidc.keys import FileKeyManager, KeyFileError


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_creates_key_file_0600(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    FileKeyManager(path)
    pem = path.read_bytes()
    assert pem.startswith(b"-----BEGIN ")
    assert b"PRIVATE" in pem
    assert _mode(path) == 0o600


@pytest.mark.anyio
async def test_key_survives_restart(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    first = await FileKeyManager(path).get_active_signing_key()
    second = await FileKeyManager(path).get_active_signing_key()
    assert first.kid == second.kid
    assert first.private_pem == second.private_pem


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644])
def test_refuses_group_or_world_readable_file(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "oidc.pem"
    FileKeyManager(path)
    path.chmod(mode)
    with pytest.raises(KeyFileError, match="chmod 600"):
        FileKeyManager(path)


@pytest.mark.parametrize("mode", [0o640, 0o600, 0o440])
def test_group_readable_accepts_a_group_only_file(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "oidc.pem"
    FileKeyManager(path)
    path.chmod(mode)
    FileKeyManager(path, group_readable=True)


@pytest.mark.parametrize("mode", [0o604, 0o644, 0o660])
def test_group_readable_still_refuses_others_or_group_write(
    tmp_path: Path, mode: int
) -> None:
    path = tmp_path / "oidc.pem"
    FileKeyManager(path)
    path.chmod(mode)
    with pytest.raises(KeyFileError, match="chmod 640"):
        FileKeyManager(path, group_readable=True)


def test_refuses_unparsable_file(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    path.write_bytes(b"not a key")
    path.chmod(0o600)
    with pytest.raises(KeyFileError, match=str(path)):
        FileKeyManager(path)


@pytest.mark.anyio
async def test_rotation_keeps_previous_public_key(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    manager = FileKeyManager(path)
    old = await manager.get_active_signing_key()
    token = jwt.encode({"sub": "1"}, old.private_pem, "RS256", {"kid": old.kid})

    new = await manager.rotate_key()
    assert new.kid != old.kid
    assert _mode(path) == 0o600

    # A restarted process sees both keys, the new one active.
    restarted = FileKeyManager(path)
    assert (await restarted.get_active_signing_key()).kid == new.kid
    kids = {k.kid for k in (await restarted.get_jwks()).keys}
    assert kids == {old.kid, new.kid}

    # A token signed with the old key still verifies through the JWKS.
    previous = await restarted.get_key_by_id(old.kid)
    assert previous is not None
    assert not previous.is_active
    public = jwt.PyJWK(previous.public_jwk.to_dict()).key
    assert jwt.decode(token, public, ["RS256"])["sub"] == "1"


@pytest.mark.anyio
async def test_previous_key_dropped_after_retention(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    manager = FileKeyManager(path, retention=timedelta(hours=1))
    old = await manager.get_active_signing_key()
    new = await manager.rotate_key()

    previous_file = path.with_name(path.name + ".previous")
    two_hours_ago = time.time() - 7200
    os.utime(previous_file, (two_hours_ago, two_hours_ago))

    restarted = FileKeyManager(path, retention=timedelta(hours=1))
    assert {k.kid for k in (await restarted.get_jwks()).keys} == {new.kid}
    assert await restarted.get_key_by_id(old.kid) is None
