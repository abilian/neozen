"""Configuration for `neozen serve`.

Loads runtime config from (in priority order):

1. Constructor arguments (CLI flags map to these)
2. Environment variables (NEOZEN_*)
3. `neozen.toml`: `database.url`, `security.secret_key`, `session.cookie_secure`,
   `[oauth_server]`
4. Built-in defaults; there is none for the secret key

A NEOZEN_*_FILE variant of any string env var reads the value from
a file path — for Docker / Kubernetes secret mounts.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from neozen.config.exceptions import ConfigError
from neozen.config.runtime import (
    DEFAULT_DATABASE_URL,
    database_url,
    env_or_file,
    file_config,
    secret_key,
)
from neozen.config.types import OAuthServerConfig

DEFAULT_BIND_HOST = "0.0.0.0"  # ruff: ignore[hardcoded-bind-all-interfaces] — intentional for container default
DEFAULT_BIND_PORT = 8000
DEFAULT_WORKERS = 1
DEFAULT_LOG_LEVEL = "INFO"
# Next to the default database, not in a world-writable place.
DEFAULT_SESSION_DIR = str(Path("data") / "sessions")


@dataclass
class ServeConfig:
    """Runtime configuration for `neozen serve`.

    Required at runtime:
        - `secret_key` (or NEOZEN_SECRET_KEY / _FILE)
        - `db_url`     (or NEOZEN_DATABASE_URL / _FILE)

    Optional:
        - `bind_host` (default 0.0.0.0)
        - `bind_port` (default 8000)
        - `workers`   (default 1)
        - `log_level` (default INFO)
        - `bootstrap_admin` (default True)
        - `bootstrap_admin_email` (default admin@localhost)
        - `cookie_secure` (default True): set the Secure flag on the admin
          session cookie. Turn it off only to serve over plain HTTP.
        - `session_dir` (default `data/sessions`): where admin
          sign-in sessions are kept, shared by the workers.
        - `oauth_server` (from `neozen.toml`): with `enabled = true`, the
          server is an OAuth 2.1 / OpenID Connect provider too.
    """

    db_url: str = DEFAULT_DATABASE_URL
    secret_key: str = ""
    bind_host: str = DEFAULT_BIND_HOST
    bind_port: int = DEFAULT_BIND_PORT
    workers: int = DEFAULT_WORKERS
    log_level: str = DEFAULT_LOG_LEVEL

    bootstrap_admin: bool = True
    bootstrap_admin_email: str = "admin@localhost"
    cookie_secure: bool = True
    session_dir: str = DEFAULT_SESSION_DIR
    oauth_server: OAuthServerConfig = field(default_factory=OAuthServerConfig)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ServeConfig:
        """Build a ServeConfig from environment variables.

        Honours `NEOZEN_*_FILE` for any string field, so Docker secret
        mounts work without extra glue.
        """
        e = env if env is not None else os.environ
        # An explicit environment is the whole story, no file involved.
        toml = file_config() if env is None else None

        return cls(
            db_url=database_url(env),
            secret_key=secret_key(env),
            bind_host=_str_env(e, "NEOZEN_BIND_HOST", DEFAULT_BIND_HOST),
            bind_port=_int_env(e, "NEOZEN_BIND_PORT", DEFAULT_BIND_PORT),
            workers=_int_env(e, "NEOZEN_WORKERS", DEFAULT_WORKERS),
            log_level=_str_env(e, "NEOZEN_LOG_LEVEL", DEFAULT_LOG_LEVEL),
            bootstrap_admin=_bool_env(e, "NEOZEN_BOOTSTRAP_ADMIN", default=True),
            bootstrap_admin_email=_str_env(
                e, "NEOZEN_BOOTSTRAP_ADMIN_EMAIL", "admin@localhost"
            ),
            cookie_secure=_bool_env(
                e,
                "NEOZEN_COOKIE_SECURE",
                default=toml.session.cookie_secure if toml else True,
            ),
            session_dir=_str_env(e, "NEOZEN_SESSION_DIR", DEFAULT_SESSION_DIR),
            oauth_server=toml.oauth_server if toml else OAuthServerConfig(),
        )

    def validate(self) -> list[str]:
        """Return a list of warning messages. Empty list means OK.

        Warnings are surfaced at startup but do not prevent the server
        from booting. The secret key is not among them: the console
        refuses to start without a real one (`require_secret_key`).
        """
        warnings: list[str] = []
        if self.bind_port < 1 or self.bind_port > 65535:
            warnings.append(
                f"NEOZEN_BIND_PORT={self.bind_port} is outside the valid "
                "TCP port range; the server will not bind."
            )
        if self.workers < 1:
            warnings.append(
                f"NEOZEN_WORKERS={self.workers} is less than 1; defaulting to 1 worker."
            )
        return warnings


def _str_env(env: Mapping[str, str], name: str, default: str) -> str:
    """Read an env var, falling back to `<NAME>_FILE` then to default."""
    return env_or_file(env, name) or default


def _int_env(env: Mapping[str, str], name: str, default: int) -> int:
    raw = _str_env(env, name, str(default))
    try:
        return int(raw)
    except ValueError:
        msg = f"{name}={raw!r} is not a number"
        raise ConfigError(msg) from None


def _bool_env(env: Mapping[str, str], name: str, *, default: bool) -> bool:
    """A yes/no setting; anything else is refused, not read as the default."""
    if name not in env:
        return default
    raw = env[name].strip().lower()
    if raw in {"1", "true", "yes", "on", "t", "y"}:
        return True
    if raw in {"0", "false", "no", "off", "f", "n"}:
        return False
    msg = f"{name}={env[name]!r} is neither true nor false"
    raise ConfigError(msg)
