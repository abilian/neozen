"""Settings a running process reads: the environment, then `neozen.toml`.

`neozen serve`, the CLI and the migrations all find their database here, so
they can't disagree about which one they are working on.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path

from sqlalchemy.engine import make_url

from .exceptions import ConfigError
from .loader import find_config_file, load_config
from .types import DEFAULT_DATABASE_URL, NeoZenConfig


def env_or_file(env: Mapping[str, str], name: str) -> str | None:
    """`name` from the environment, else the contents of the file `name_FILE`.

    Raises:
        ConfigError: `name_FILE` is set but can't be read. Falling back to a
            default would start the server on the wrong secret or database.
    """
    if env.get(name):
        return env[name]
    file_path = env.get(f"{name}_FILE")
    if not file_path:
        return None
    try:
        return Path(file_path).read_text(encoding="utf-8").strip()
    except OSError as e:
        msg = f"Cannot read {name}_FILE at {file_path}: {e}"
        raise ConfigError(msg) from e


def file_config() -> NeoZenConfig | None:
    """The settings in `neozen.toml`, if there is such a file."""
    return load_config() if find_config_file() else None


def database_url(env: Mapping[str, str] | None = None) -> str:
    """The database to use: the environment, then `neozen.toml`, then the default.

    Given ``env``, that environment alone is read, no file.
    """
    url = _setting(env, "NEOZEN_DATABASE_URL", lambda config: config.database.url)
    return url or DEFAULT_DATABASE_URL


def secret_key(env: Mapping[str, str] | None = None) -> str:
    """The secret key: the environment, then `neozen.toml`; "" if neither sets it.

    Given ``env``, that environment alone is read, no file.
    """
    key = _setting(env, "NEOZEN_SECRET_KEY", lambda config: config.security.secret_key)
    return key or ""


def _setting(
    env: Mapping[str, str] | None,
    name: str,
    from_file: Callable[[NeoZenConfig], str],
) -> str | None:
    if env is not None:
        return env_or_file(env, name)
    if value := env_or_file(os.environ, name):
        return value
    config = file_config()
    return from_file(config) if config else None


def ensure_sqlite_directory(url: str) -> None:
    """Create the directory of a SQLite database file, which SQLite won't."""
    parsed = make_url(url)
    database = parsed.database
    if parsed.get_backend_name() == "sqlite" and database and database != ":memory:":
        Path(database).parent.mkdir(parents=True, exist_ok=True)


__all__ = [
    "DEFAULT_DATABASE_URL",
    "database_url",
    "ensure_sqlite_directory",
    "env_or_file",
    "file_config",
    "secret_key",
]
