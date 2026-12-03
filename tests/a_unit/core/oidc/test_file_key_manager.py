"""Tests for the file-backed OIDC signing key manager (N3)."""

from __future__ import annotations

import os
import stat
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

if sys.platform != "win32":
    import fcntl

import anyio
import jwt
import pytest

from neozen.core.oidc import keys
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


@pytest.mark.anyio
async def test_each_retired_key_stays_for_retention(tmp_path: Path) -> None:
    """A second rotation used to drop the first key, whose tokens were live."""
    path = tmp_path / "oidc.pem"
    manager = FileKeyManager(path, retention=timedelta(hours=1))
    first = await manager.get_active_signing_key()
    second = await manager.rotate_key()
    third = await manager.rotate_key()

    restarted = FileKeyManager(path, retention=timedelta(hours=1))
    kids = {first.kid, second.kid, third.kid}
    assert {k.kid for k in (await restarted.get_jwks()).keys} == kids
    assert await restarted.get_key_by_id(first.kid) is not None


def _age_retired_keys(directory: Path, *, hours: int) -> None:
    then = time.time() - hours * 3600
    for retired in directory.glob("*.previous*"):
        os.utime(retired, (then, then))


def _names(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


@pytest.mark.anyio
async def test_a_rotation_deletes_the_keys_past_retention(tmp_path: Path) -> None:
    path = tmp_path / "oidc.pem"
    manager = FileKeyManager(path, retention=timedelta(hours=1))
    await manager.rotate_key()
    await manager.rotate_key()
    _age_retired_keys(tmp_path, hours=2)

    last = await manager.rotate_key()

    assert _names(tmp_path) == ["oidc.pem", "oidc.pem.lock", "oidc.pem.previous"]
    assert len((await manager.get_jwks()).keys) == 2
    assert (await manager.get_active_signing_key()).kid == last.kid


@pytest.mark.anyio
async def test_a_rotation_reaches_other_workers(tmp_path: Path) -> None:
    path = tmp_path / "key.pem"
    rotating = FileKeyManager(path)
    other = FileKeyManager(path)
    old = await other.get_active_signing_key()

    new = await rotating.rotate_key()

    assert (await other.get_active_signing_key()).kid == new.kid
    assert {key.kid for key in (await other.get_jwks()).keys} == {old.kid, new.kid}
    assert await other.get_key_by_id(old.kid) is not None


@pytest.mark.anyio
async def test_a_worker_reading_during_a_rotation_keeps_every_retired_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It listed the older keys, then found the last one moved among them."""
    path = tmp_path / "key.pem"
    reading = FileKeyManager(path)
    rotating = FileKeyManager(path)
    first = await reading.get_active_signing_key()
    await rotating.rotate_key()
    load = keys._load_key_file
    rotated = False

    def load_while_rotating(key_path: Path, **kwargs: Any) -> keys.SigningKey:
        nonlocal rotated
        if key_path == reading.previous_path and not rotated:
            rotated = True  # another process rotates once more, meanwhile
            worker = threading.Thread(target=anyio.run, args=(rotating.rotate_key,))
            worker.start()
            worker.join()
        return load(key_path, **kwargs)

    monkeypatch.setattr(keys, "_load_key_file", load_while_rotating)

    assert await reading.get_key_by_id(first.kid) is not None
    assert rotated


def test_workers_starting_together_agree_on_one_key(tmp_path: Path) -> None:
    path = tmp_path / "key.pem"
    kids: list[str] = []

    def start() -> None:
        manager = FileKeyManager(path)
        kids.append(manager._active.kid)

    threads = [threading.Thread(target=start) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(kids) == 6
    assert len(set(kids)) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["key.pem"]


@pytest.mark.skipif(sys.platform == "win32", reason="no flock on Windows")
def test_a_rotation_waits_for_the_one_under_way(tmp_path: Path) -> None:
    """Another process rotating holds the lock: this one starts after it."""
    path = tmp_path / "key.pem"
    manager = FileKeyManager(path)
    before = manager._active.kid
    rotated: list[str] = []

    def rotate() -> None:
        rotated.append(anyio.run(manager.rotate_key).kid)

    with (tmp_path / "key.pem.lock").open("w") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        thread = threading.Thread(target=rotate)
        thread.start()
        thread.join(timeout=0.5)
        assert thread.is_alive()
        assert manager._active.kid == before
    thread.join(timeout=10)

    assert not thread.is_alive()
    assert rotated == [manager._active.kid] != [before]
