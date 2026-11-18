"""Utilities and helpers for cryptographic operations."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import secrets
import string
import unicodedata
import zlib
from typing import Any, Literal

from pwdlib.exceptions import HasherNotAvailable, UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.base import ensure_str

FLASK_SECURITY_MARKER = "$fsx$"


def _crc32_to_base62(number: int) -> str:
    """Convert a 32-bit integer to a base62 string.

    Args:
        number: The 32-bit integer to convert.

    Returns:
        The base62 encoded string.

    """
    characters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    base = len(characters)
    encoded = ""
    while number:
        number, remainder = divmod(number, base)
        encoded = characters[remainder] + encoded
    return encoded.zfill(6)  # Ensure the checksum is 6 characters long


def generate_token(*, prefix: str = "") -> str:
    """Generate a random token with a CRC32 checksum.

    Args:
        prefix: An optional prefix to prepend to the token.

    Returns:
        The generated token with checksum.

    """
    # Generate a high entropy random token
    token = "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(37)
    )

    # Calculate a 32-bit CRC checksum
    checksum = zlib.crc32(token.encode("utf-8")) & 0xFFFFFFFF
    checksum_base62 = _crc32_to_base62(checksum)

    # Concatenate the prefix, token, and checksum
    return f"{prefix}{token}{checksum_base62}"


def get_token_hash(token: str, key: str) -> str:
    """Calculate the HMAC-SHA256 hash of a token.

    Args:
        token: The token to hash.
        key: The secret key used for HMAC.

    Returns:
        The hexadecimal representation of the HMAC-SHA256 hash.

    """
    # Tokens arrive from the outside: a non-ASCII one is just a wrong one.
    hash_obj = hmac.new(key.encode(), token.encode(), hashlib.sha256)
    return hash_obj.hexdigest()


def generate_token_hash_pair(key: str, *, prefix: str = "") -> tuple[str, str]:
    """Generate a token and its corresponding HMAC-SHA256 hash.

    Only the hash should be stored in a database.

    The token includes a CRC32 checksum for integrity verification.

    It follows the GitHub recommendations for token generation:
        https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/

    Args:
        key: The secret key used for HMAC.
        prefix: An optional prefix to prepend to the token.

    Returns:
        A tuple containing the generated token and its HMAC-SHA256 hash.

    """
    token = generate_token(prefix=prefix)
    return token, get_token_hash(token, key=key)


class FlaskSecurityHasher:
    """A pwdlib hasher that verifies hashes taken over from Flask-Security-Too.

    Flask-Security normalizes the password, pre-hashes it as
    base64(HMAC-SHA512(salt, password)), and hashes that with argon2 or
    bcrypt. Its argon2 hashes look like native ones, so an imported hash
    carries `FLASK_SECURITY_MARKER` in front, and only marked hashes are
    claimed. List it after the native hasher: `verify_and_update` then
    rewrites a verified legacy hash as a native one. bcrypt hashes need
    `neozen[password]`.
    """

    def __init__(
        self,
        salt: str,
        *,
        normalize_form: Literal["NFC", "NFD", "NFKC", "NFKD"] = "NFKD",
    ) -> None:
        self.salt = salt.encode()
        self.normalize_form: Literal["NFC", "NFD", "NFKC", "NFKD"] = normalize_form

    @classmethod
    def identify(cls, hash: str | bytes) -> bool:
        return ensure_str(hash).startswith(FLASK_SECURITY_MARKER)

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        msg = "FlaskSecurityHasher only verifies: list a native hasher first"
        raise RuntimeError(msg)

    def verify(self, password: str | bytes, hash: str | bytes) -> bool:
        inner = ensure_str(hash).removeprefix(FLASK_SECURITY_MARKER)
        normalized = unicodedata.normalize(self.normalize_form, ensure_str(password))
        digest = hmac.new(self.salt, normalized.encode(), hashlib.sha512).digest()
        secret = base64.b64encode(digest)
        if Argon2Hasher.identify(inner):
            return Argon2Hasher().verify(secret, inner)
        from pwdlib.hashers import bcrypt  # ruff: ignore[import-outside-top-level]  # ken: password extra

        if bcrypt.BcryptHasher.identify(inner):
            # bcrypt reads at most 72 bytes; Flask-Security truncated to that
            return bcrypt.BcryptHasher().verify(secret[:72], inner)
        raise UnknownHashError(inner)

    def check_needs_rehash(self, hash: str | bytes) -> bool:
        return True


def is_password_hash(value: str) -> bool:
    """Whether a hasher the password factor can use recognizes `value`.

    Argon2, Flask-Security, and bcrypt when installed (``neozen[password]``).
    """
    hashers: list[Any] = [Argon2Hasher, FlaskSecurityHasher]
    with contextlib.suppress(HasherNotAvailable):
        from pwdlib.hashers.bcrypt import BcryptHasher  # ruff: ignore[import-outside-top-level]

        hashers.append(BcryptHasher)
    return any(hasher.identify(value) for hasher in hashers)


__all__ = [
    "FLASK_SECURITY_MARKER",
    "FlaskSecurityHasher",
    "generate_token",
    "generate_token_hash_pair",
    "get_token_hash",
    "is_password_hash",
]
