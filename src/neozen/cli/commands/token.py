"""Personal API token commands: issue, list and revoke."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from neozen.cli.database import in_session
from neozen.core.api_tokens import token_scopes
from neozen.core.organizations import APPLICATION
from neozen.storage.sqlalchemy import SubjectRepository, api_token_service

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from neozen.storage.sqlalchemy.models import ApiToken


def _describe(token: ApiToken) -> dict[str, Any]:
    def when(moment: datetime | None) -> str | None:
        return None if moment is None else moment.isoformat()

    return {
        "id": token.id,
        "subject_id": token.subject_id,
        "name": token.name,
        "hint": token.hint,
        "scopes": sorted(token_scopes(token)),
        "created_at": when(token.created_at),
        "expires_at": when(token.expires_at),
        "last_used_at": when(token.last_used_at),
    }


def issue(args: argparse.Namespace) -> int:
    """Issue a token; the secret alone goes to standard output."""
    expires_at = (
        None
        if args.expires_in is None
        else datetime.now(UTC) + timedelta(days=args.expires_in)
    )

    async def run(session: AsyncSession) -> tuple[dict[str, Any], str]:
        if not await SubjectRepository(session=session).exists(id=args.subject_id):
            msg = f"No subject {args.subject_id}"
            raise ValueError(msg)
        token, secret = await api_token_service(session).issue(
            args.subject_id,
            args.name,
            prefix=args.prefix,
            expires_at=expires_at,
            actor_id=APPLICATION,
            scopes=args.scopes or (),
        )
        return _describe(token), secret

    # Shown once committed: a secret that was never stored would not work.
    token, secret = in_session(run)
    print(
        f"Token {token['id']} issued to {token['subject_id']}, expires "
        f"{token['expires_at'] or 'never'}. Save it now: it is shown once.",
        file=sys.stderr,
    )
    print(secret)
    return 0


def list_tokens(args: argparse.Namespace) -> int:
    """List the tokens that still work."""

    async def run(session: AsyncSession) -> list[dict[str, Any]]:
        tokens = await api_token_service(session).list_tokens(args.subject_id)
        return [_describe(t) for t in sorted(tokens, key=lambda t: t.created_at)]

    tokens = in_session(run)
    if args.format == "json":
        print(json.dumps(tokens, indent=2))
        return 0
    if not tokens:
        print("No tokens.")
        return 0
    print(f"{'ID':<36} {'Subject':<24} {'Name':<20} {'Hint':<14} Expires")
    for t in tokens:
        print(
            f"{t['id']:<36} {t['subject_id']:<24} {t['name'][:20]:<20} "
            f"{t['hint']:<14} {t['expires_at'] or 'never'}"
        )
    return 0


def revoke(args: argparse.Namespace) -> int:
    """Revoke a token; one revoked already stays as it was."""

    async def run(session: AsyncSession) -> None:
        await api_token_service(session).revoke(args.token_id, actor_id=APPLICATION)

    in_session(run)
    print(f"Token {args.token_id} revoked.")
    return 0
