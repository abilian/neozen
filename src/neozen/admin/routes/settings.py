"""Admin console settings page: the configuration the console runs with."""

from __future__ import annotations

from litestar import Request, Response, get
from sqlalchemy.engine import make_url

from neozen.admin.config import SESSION_MAX_AGE, AdminConfig
from neozen.admin.web import render_template


@get("/settings", sync_to_thread=False)
def settings(request: Request) -> Response:
    """Show the console's effective configuration, read-only."""
    config: AdminConfig = request.app.state.config
    return render_template(
        request,
        "settings/index.html",
        {
            "config": config,
            "database": make_url(config.db_url).render_as_string(hide_password=True),
            "session_max_age": SESSION_MAX_AGE,
        },
    )
