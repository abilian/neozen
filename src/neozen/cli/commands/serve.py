"""`neozen serve` — production-mode Litestar entry point.

Boots a unified Litestar application exposing the admin console,
health endpoints, and (in a follow-up) the OIDC provider and SCIM
endpoints. Intended for the secondary self-hosted-IAM audience —
the path from `pip install neozen` to a running container.

This is the CLI front-end. The composition logic lives in
`neozen.serve.app.build_serve_app`.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import Any

from neozen.serve import ServeConfig, build_serve_app


def serve(args: argparse.Namespace) -> int:
    """Run the production server.

    Returns the exit code (0 for clean shutdown, non-zero on error).
    """
    try:
        import uvicorn  # ruff: ignore[import-outside-top-level]
    except ImportError:
        print(
            "uvicorn is not installed. Install it with "
            "`pip install neozen[demo]` or `pip install uvicorn`.",
            file=sys.stderr,
        )
        return 1

    config = ServeConfig.from_env()

    # CLI flags override env vars
    if getattr(args, "host", None) is not None:
        config.bind_host = args.host
    if getattr(args, "port", None) is not None:
        config.bind_port = args.port
    if getattr(args, "workers", None) is not None:
        config.workers = args.workers
    if getattr(args, "log_level", None) is not None:
        config.log_level = args.log_level
    if getattr(args, "no_bootstrap", False):
        config.bootstrap_admin = False

    print(
        f"[neozen serve] starting on http://{config.bind_host}:{config.bind_port} "
        f"with {config.workers} worker(s)",
        file=sys.stderr,
    )
    options: dict[str, Any] = {
        "host": config.bind_host,
        "port": config.bind_port,
        "log_level": config.log_level.lower(),
    }

    if config.workers <= 1:
        uvicorn.run(build_serve_app(config), **options)
        return 0

    # Each worker builds its own app from the environment. The first-run
    # setup (schema, built-in roles, first admin) runs once, here, instead
    # of racing in every worker.
    asyncio.run(_first_run_setup(config))
    os.environ["NEOZEN_BOOTSTRAP_ADMIN"] = "false"
    uvicorn.run(
        "neozen.serve.app:build_serve_app",
        factory=True,
        workers=config.workers,
        **options,
    )
    return 0


async def _first_run_setup(config: ServeConfig) -> None:
    """Run the app's startup (and shutdown) hooks, without serving it."""
    async with build_serve_app(config).lifespan():
        pass
