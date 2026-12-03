"""Key management for OIDC ID token signing.

Provides JWK/JWKS dataclasses, a `KeyManager` protocol, an in-memory
implementation for tests (`InMemoryKeyManager`, RS256 or ES256 keys) and
a file-backed one for production (`FileKeyManager`, RS256). Keys are
generated via the `cryptography` library.
"""

from __future__ import annotations

import base64
import contextlib
import glob
import hashlib
import json
import os
import secrets
import stat
import sys
import time
from collections.abc import Generator, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

from neozen.core.exceptions import NeoZenException

if sys.platform != "win32":
    import fcntl

SigningAlgorithm = Literal["RS256", "ES256"]


def _b64url(raw: bytes) -> str:
    """Encode bytes as base64url (no padding)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_uint(value: int) -> str:
    """Encode an unsigned integer as base64url (no padding)."""
    byte_length = (value.bit_length() + 7) // 8
    return _b64url(value.to_bytes(byte_length, "big"))


@dataclass(frozen=True)
class JWK:
    """A JSON Web Key (RFC 7517).

    Supports RSA and EC keys. The `kid` (key ID) is used to identify
    which key was used to sign a JWT.
    """

    kty: str  # Key type (RSA, EC)
    kid: str  # Key ID
    use: str  # "sig" for signing
    alg: str  # Algorithm (RS256, ES256)
    # RSA fields
    n: str | None = None  # Modulus (base64url)
    e: str | None = None  # Exponent (base64url)
    # EC fields
    crv: str | None = None  # Curve
    x: str | None = None
    y: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary (omits None fields)."""
        result: dict[str, Any] = {
            "kty": self.kty,
            "kid": self.kid,
            "use": self.use,
            "alg": self.alg,
        }
        for key in ("n", "e", "crv", "x", "y"):
            value = getattr(self, key)
            if value is not None:
                result[key] = value
        return result


@dataclass(frozen=True)
class JWKS:
    """A JSON Web Key Set (RFC 7517 Section 5)."""

    keys: list[JWK] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"keys": [k.to_dict() for k in self.keys]}


@dataclass(frozen=True)
class SigningKey:
    """A signing key with its private material.

    `private_pem` is the PEM-encoded private key bytes used by the
    JWT library to sign tokens. `public_jwk` is the public-only
    representation that goes into the JWKS endpoint.
    """

    kid: str
    alg: str
    private_pem: bytes
    public_jwk: JWK
    is_active: bool = True


class KeyManager(Protocol):
    """Protocol for managing OIDC signing keys."""

    async def get_active_signing_key(self) -> SigningKey:
        """Get the current active signing key."""
        ...

    async def get_jwks(self) -> JWKS:
        """Get the public JWKS for token verification.

        Should include all keys (active + recently rotated) so
        previously-issued tokens can still be verified.
        """
        ...

    async def get_key_by_id(self, kid: str) -> SigningKey | None:
        """Look up a key by its `kid`."""
        ...

    async def rotate_key(self) -> SigningKey:
        """Generate a new key and mark it active.

        The previously active key is kept for verification of
        outstanding tokens.
        """
        ...


def _generate_rsa_private_pem() -> bytes:
    """Generate an RSA-2048 private key, PEM-encoded (PKCS#8).

    Uses the `cryptography` library, which is a dependency of
    `pyjwt[crypto]`.
    """
    # Lazy import: pyjwt[crypto] / cryptography is an optional extra.
    from cryptography.hazmat.primitives import serialization  # ruff: ignore[import-outside-top-level]
    from cryptography.hazmat.primitives.asymmetric import rsa  # ruff: ignore[import-outside-top-level]

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _signing_key_from_pem(
    private_pem: bytes, kid: str | None = None, *, is_active: bool = True
) -> SigningKey:
    """Build an RS256 `SigningKey` from a PEM private key.

    Without an explicit `kid`, the key ID is the RFC 7638 thumbprint of
    the public key, so it is stable across process restarts.
    """
    from cryptography.hazmat.primitives import serialization  # ruff: ignore[import-outside-top-level]
    from cryptography.hazmat.primitives.asymmetric import rsa  # ruff: ignore[import-outside-top-level]

    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        msg = "OIDC signing key must be an RSA private key"
        raise TypeError(msg)
    numbers = private_key.public_key().public_numbers()
    n, e = _b64url_uint(numbers.n), _b64url_uint(numbers.e)
    if kid is None:
        canonical = json.dumps({"e": e, "kty": "RSA", "n": n}, separators=(",", ":"))
        kid = _b64url(hashlib.sha256(canonical.encode()).digest())
    return SigningKey(
        kid=kid,
        alg="RS256",
        private_pem=private_pem,
        public_jwk=JWK(kty="RSA", kid=kid, use="sig", alg="RS256", n=n, e=e),
        is_active=is_active,
    )


def _generate_signing_key(alg: SigningAlgorithm) -> SigningKey:
    """Generate a signing key: RSA 2048 for RS256, P-256 for ES256."""
    kid = secrets.token_urlsafe(16)
    if alg == "RS256":
        return _signing_key_from_pem(_generate_rsa_private_pem(), kid)

    # Lazy import: pyjwt[crypto] / cryptography is an optional extra.
    from cryptography.hazmat.primitives import serialization  # ruff: ignore[import-outside-top-level]
    from cryptography.hazmat.primitives.asymmetric import ec  # ruff: ignore[import-outside-top-level]

    private_key = ec.generate_private_key(ec.SECP256R1())
    ec_numbers = private_key.public_key().public_numbers()
    # RFC 7518 §6.2.1: coordinates are the full 32 bytes for P-256.
    public_jwk = JWK(
        kty="EC",
        kid=kid,
        use="sig",
        alg=alg,
        crv="P-256",
        x=_b64url(ec_numbers.x.to_bytes(32, "big")),
        y=_b64url(ec_numbers.y.to_bytes(32, "big")),
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return SigningKey(kid=kid, alg=alg, private_pem=private_pem, public_jwk=public_jwk)


class InMemoryKeyManager:
    """In-memory `KeyManager` for development and testing.

    Generates keys on first access, using `algorithm`. Not suitable for
    production: keys are lost on process restart.

    Example:
        manager = InMemoryKeyManager()
        key = await manager.get_active_signing_key()
        jwks = await manager.get_jwks()
    """

    def __init__(self, algorithm: SigningAlgorithm = "RS256") -> None:
        self.algorithm = algorithm
        self._keys: dict[str, SigningKey] = {}
        self._active_kid: str | None = None

    async def get_active_signing_key(self) -> SigningKey:
        if self._active_kid is None:
            await self.rotate_key()
        assert self._active_kid is not None
        return self._keys[self._active_kid]

    async def get_jwks(self) -> JWKS:
        if not self._keys:
            await self.rotate_key()
        return JWKS(keys=[k.public_jwk for k in self._keys.values()])

    async def get_key_by_id(self, kid: str) -> SigningKey | None:
        return self._keys.get(kid)

    async def rotate_key(self) -> SigningKey:
        # Mark previous active key as inactive (still kept for verification)
        if self._active_kid is not None:
            old = self._keys[self._active_kid]
            self._keys[self._active_kid] = SigningKey(
                kid=old.kid,
                alg=old.alg,
                private_pem=old.private_pem,
                public_jwk=old.public_jwk,
                is_active=False,
            )

        new_key = _generate_signing_key(self.algorithm)
        self._keys[new_key.kid] = new_key
        self._active_kid = new_key.kid
        return new_key

    def add_key(self, key: SigningKey) -> None:
        """Manually add a pre-generated key (for testing)."""
        self._keys[key.kid] = key
        if key.is_active:
            self._active_kid = key.kid


class KeyFileError(NeoZenException):
    """A signing key file is unsafe or unreadable."""


DEFAULT_KEY_RETENTION = timedelta(days=1)


class FileKeyManager:
    """`KeyManager` persisting the signing key as a PEM file.

    The active key lives at `path`. The file is created with mode 0600 if
    it does not exist; an existing file readable by others is refused, and
    so is one readable by its group unless `group_readable` (for a host that
    keeps its secrets `root:<service group> 0640`), as is one that does not
    hold an RSA private key. The `kid` is
    the key's RFC 7638 thumbprint, so it is the same after a restart.

    `rotate_key()` moves the active key to `<path>.previous` and writes a
    new one; the key that was there goes to `<path>.previous.<time>`. A
    retired key stays in the JWKS (and in `get_key_by_id`) for `retention`
    after its rotation, which must exceed the lifetime of the tokens it
    signed, however many rotations follow; a rotation deletes those older.
    The rotation time is the file's mtime, so copying the key files keeps
    it only with `cp -p`. Rotations take turns, on a lock on `<path>.lock`
    that the system releases if the process dies; two at once could lose
    the key the first made. Not on Windows, which has no such lock: rotate
    from one process there.

    The constructor reads (or creates) the files synchronously, so a bad
    key file fails at startup rather than at the first token request.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        retention: timedelta = DEFAULT_KEY_RETENTION,
        group_readable: bool = False,
    ) -> None:
        self.path = Path(path)
        self._forbidden_mode = 0o037 if group_readable else 0o077
        self.previous_path = self.path.with_name(self.path.name + ".previous")
        self.retention = retention
        if not self.path.exists():
            _create_key_file(self.path)
        self._load()

    def _retired_paths(self) -> Iterator[Path]:
        """The files of the retired keys, the last one first, and read
        before the others are listed: a rotation links it among them, then
        replaces it, so a key it retires is always in one or the other."""
        yield self.previous_path
        pattern = f"{glob.escape(self.previous_path.name)}.[0-9]*"
        yield from sorted(self.path.parent.glob(pattern), reverse=True)

    def _stamp(self) -> tuple[int, int]:
        """Which key file `path` is: a rotation replaces it with another
        inode, whose mtime alone may equal the last one's."""
        status = self.path.stat()
        return status.st_ino, status.st_mtime_ns

    def _load(self) -> None:
        self._loaded_stamp = self._stamp()
        self._active = _load_key_file(
            self.path, is_active=True, forbidden_mode=self._forbidden_mode
        )
        self._retired: list[tuple[float, SigningKey]] = []
        seen = {self._active.kid}  # a rotation in progress has two names for one
        for path in self._retired_paths():
            try:
                rotated_at = path.stat().st_mtime
                key = _load_key_file(
                    path, is_active=False, forbidden_mode=self._forbidden_mode
                )
            except FileNotFoundError:  # deleted by a rotation
                continue
            if key.kid not in seen:
                seen.add(key.kid)
                self._retired.append((rotated_at, key))

    def _follow_rotation(self) -> None:
        """Pick up a rotation done by another process."""
        if self._stamp() != self._loaded_stamp:
            self._load()

    def _live_keys(self) -> list[SigningKey]:
        """The active key, then the retired ones still within `retention`."""
        oldest = time.time() - self.retention.total_seconds()
        live = [key for rotated_at, key in self._retired if rotated_at >= oldest]
        return [self._active, *live]

    async def get_active_signing_key(self) -> SigningKey:
        self._follow_rotation()
        return self._active

    async def get_jwks(self) -> JWKS:
        self._follow_rotation()
        return JWKS(keys=[k.public_jwk for k in self._live_keys()])

    async def get_key_by_id(self, kid: str) -> SigningKey | None:
        self._follow_rotation()
        return next((k for k in self._live_keys() if k.kid == kid), None)

    async def rotate_key(self) -> SigningKey:
        with _one_rotation_at_a_time(self.path):
            return self._rotate()

    def _rotate(self) -> SigningKey:
        staging = _staged_key_file(self.path)
        oldest = time.time() - self.retention.total_seconds()
        for path in list(self._retired_paths()):
            try:
                rotated = path.stat()
            except FileNotFoundError:
                continue
            if rotated.st_mtime < oldest:
                path.unlink(missing_ok=True)
            elif path == self.previous_path:  # its tokens may still be live
                # Linked, not moved: a process reading the keys meanwhile
                # finds it under one name or the other.
                kept = path.with_name(f"{path.name}.{rotated.st_mtime_ns}")
                with contextlib.suppress(FileExistsError):  # kept already
                    os.link(path, kept)
        # `path` never goes missing, so another process can read it throughout.
        keep = _unique_sibling(self.previous_path)
        os.link(self.path, keep)
        keep.replace(self.previous_path)
        os.utime(self.previous_path)
        staging.replace(self.path)
        self._load()
        return self._active


@contextlib.contextmanager
def _one_rotation_at_a_time(path: Path) -> Generator[None]:
    """Wait for any other rotation of `path`'s key, then hold its lock."""
    if sys.platform == "win32":
        yield
        return
    lock = os.open(path.with_name(path.name + ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)  # and with it the lock


def _unique_sibling(path: Path) -> Path:
    """A temporary name next to `path`, which no retired key's matches."""
    return path.with_name(f"{path.name}.tmp-{secrets.token_hex(8)}")


def _staged_key_file(path: Path) -> Path:
    """A complete new key file next to `path`."""
    staging = _unique_sibling(path)
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(_generate_rsa_private_pem())
    return staging


def _create_key_file(path: Path) -> None:
    """Create `path` complete or not at all; of several workers, one wins."""
    staging = _staged_key_file(path)
    try:
        os.link(staging, path)
    except FileExistsError:
        pass  # another worker got there first: its key is the key
    finally:
        staging.unlink()


def _load_key_file(
    path: Path, *, is_active: bool, forbidden_mode: int = 0o077
) -> SigningKey:
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & forbidden_mode:
        allowed = 0o777 & ~forbidden_mode & 0o640
        msg = (
            f"OIDC signing key {path} is too widely readable "
            f"(mode {mode:04o}); run `chmod {allowed:o} {path}`"
        )
        raise KeyFileError(msg)
    try:
        return _signing_key_from_pem(path.read_bytes(), is_active=is_active)
    except (ValueError, TypeError) as e:
        msg = f"OIDC signing key {path} is not a PEM RSA private key: {e}"
        raise KeyFileError(msg) from e


__all__ = [
    "JWK",
    "JWKS",
    "FileKeyManager",
    "InMemoryKeyManager",
    "KeyFileError",
    "KeyManager",
    "SigningAlgorithm",
    "SigningKey",
]
