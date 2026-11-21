"""OAuth client management commands."""

from __future__ import annotations

import argparse
import json
from typing import Any

from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.core.oauth.client_service import OAuthClientService
from neozen.storage.sqlalchemy.oauth_models import OAuthClient
from neozen.storage.sqlalchemy.oauth_repositories import OAuthClientRepository


def _service(session: AsyncSession) -> OAuthClientService[Any]:
    return OAuthClientService(
        OAuthClientRepository(session=session), PasswordHash.recommended()
    )


def _describe(client: OAuthClient) -> dict[str, Any]:
    return {
        "client_id": client.client_id,
        "name": client.client_name,
        "type": client.client_type,
        "redirect_uris": json.loads(client.redirect_uris),
        "allowed_scopes": client.allowed_scopes.split(),
        "grant_types": client.allowed_grant_types.split(),
        "is_active": client.is_active,
        "backchannel_logout_uri": client.backchannel_logout_uri,
    }


def _print_client(client: dict[str, Any]) -> None:
    print(f"  Name:           {client['name']}")
    print(f"  Client ID:      {client['client_id']}")
    print(f"  Type:           {client['type']}")
    print(f"  Active:         {'Yes' if client['is_active'] else 'No'}")
    if client["redirect_uris"]:
        print("  Redirect URIs:")
        for uri in client["redirect_uris"]:
            print(f"    - {uri}")
    print(f"  Allowed Scopes: {' '.join(client['allowed_scopes']) or '(none)'}")
    print(f"  Grant Types:    {' '.join(client['grant_types'])}")
    if client["backchannel_logout_uri"]:
        print(f"  Back-channel:   {client['backchannel_logout_uri']}")


def create(args: argparse.Namespace) -> int:
    """Create a new OAuth client."""
    client_type = "confidential" if args.confidential else "public"

    async def run(session: AsyncSession) -> tuple[dict[str, Any], str | None]:
        client, credentials = await _service(session).create_client(
            args.name,
            args.redirect_uris or [],
            client_type=client_type,
            allowed_scopes=args.scopes,
            allowed_grant_types=args.grant_types,
            token_endpoint_auth_method=(
                "client_secret_basic" if args.confidential else "none"
            ),
            backchannel_logout_uri=args.backchannel_logout_uri,
        )
        return _describe(client), credentials.client_secret

    # Shown once committed: a secret that was never stored would not work.
    client, secret = in_session(run)
    print("OAuth client created successfully!")
    print()
    _print_client(client)
    if secret:
        print(f"  Client Secret:  {secret}")
        print()
        print("  IMPORTANT: Save the client secret now - it cannot be recovered!")
    return 0


def list_clients(args: argparse.Namespace) -> int:
    """List all OAuth clients."""

    async def run(session: AsyncSession) -> int:
        clients = [
            _describe(c)
            for c in await OAuthClientRepository(session=session).get_many_by()
        ]
        if args.format == "json":
            print(json.dumps({"clients": clients}, indent=2))
            return 0
        print("OAuth Clients")
        print("-" * 80)
        if not clients:
            print("(No clients found)")
        for c in clients:
            active = "Yes" if c["is_active"] else "No"
            print(f"{c['client_id']:<66} {c['type']:<13} {active:<4} {c['name']}")
        print()
        print(f"Total: {len(clients)} client(s)")
        return 0

    return in_session(run)


def show(args: argparse.Namespace) -> int:
    """Show details of an OAuth client."""

    async def run(session: AsyncSession) -> int:
        _print_client(_describe(await _service(session).get_client(args.client_id)))
        return 0

    return in_session(run)


def rotate_secret(args: argparse.Namespace) -> int:
    """Rotate a confidential client's secret."""

    async def run(session: AsyncSession) -> str:
        return await _service(session).rotate_secret(args.client_id)

    secret = in_session(run)  # shown once committed, as in `create`
    print(f"Rotated secret for client: {args.client_id}")
    print()
    print(f"  New Secret: {secret}")
    print()
    print("  IMPORTANT: Save the new secret now - it cannot be recovered!")
    print("  The old secret no longer works.")
    return 0


def deactivate(args: argparse.Namespace) -> int:
    """Deactivate an OAuth client."""

    async def run(session: AsyncSession) -> int:
        await _service(session).deactivate_client(args.client_id)
        print(f"Deactivated client: {args.client_id}")
        print("The client can no longer authenticate or obtain tokens.")
        return 0

    return in_session(run)


def activate(args: argparse.Namespace) -> int:
    """Activate an OAuth client."""

    async def run(session: AsyncSession) -> int:
        await _service(session).activate_client(args.client_id)
        print(f"Activated client: {args.client_id}")
        print("The client can now authenticate and obtain tokens.")
        return 0

    return in_session(run)
