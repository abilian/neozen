"""Admin UI configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from neozen.core.organizations import ResourcesIn, resources_unknown

# How long a console sign-in lasts.
SESSION_MAX_AGE = timedelta(days=1)


@dataclass
class AdminConfig:
    """Configuration for the NeoZen Admin UI.

    Attributes:
        db_url: SQLAlchemy database URL
        secret_key: Signs the console's CSRF tokens
        require_role: Role required to access admin (default: "admin")
        cookie_name: Session cookie name
        cookie_secure: Whether to set Secure flag on cookies
        session_dir: Where sign-in sessions are kept. None keeps them in
            memory, which suits one process; give a directory when several
            workers serve the console, or to keep sessions across restarts.
        mount_path: The path the console is mounted at, for a host that
            doesn't say so in the ASGI `root_path` (Litestar's mounts).
            Starlette's `Mount` and a proxy's `--root-path` do: leave it
            empty for them.
        resources_in: Which of the resources someone holds a role on are an
            organization's, as for `OrganizationService`. Without it, the
            console can't end the membership of someone who holds any.
    """

    db_url: str
    secret_key: str
    require_role: str = "admin"
    cookie_name: str = "neozen_admin_session"
    cookie_secure: bool = True
    session_dir: Path | None = None
    mount_path: str = ""
    resources_in: ResourcesIn = resources_unknown
    templates_dir: Path = field(
        default_factory=lambda: Path(__file__).parent / "templates"
    )


__all__ = ["SESSION_MAX_AGE", "AdminConfig"]
