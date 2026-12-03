"""Data management commands: dump, restore, populate.

A JSON backup of every NeoZen table, and test data generation.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from sqlalchemy import Column, Table, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.core.utils import ensure_utc

# A dump holds every NeoZen table: version 2. Version 1 held three, under
# their table names, so it restores the same way.
DUMP_VERSION = 2
_READABLE_VERSIONS = {1, DUMP_VERSION}


def _tables() -> list[Table]:
    """NeoZen's tables, each after those it refers to."""
    import neozen.storage.sqlalchemy.schema  # ruff: ignore[import-outside-top-level, unused-import]  side-effect: registers every table
    from neozen.storage.sqlalchemy.base import Base  # ruff: ignore[import-outside-top-level]

    return list(Base.metadata.sorted_tables)


def _dumped(value: Any) -> Any:
    if isinstance(value, datetime):
        # SQLite gives NeoZen's UTC times back without their zone: written
        # so, a restore on PostgreSQL would read them as the server's time.
        return ensure_utc(value).isoformat()
    if isinstance(value, Enum):
        return value.value
    return value


def _loaded(column: Column[Any], value: Any) -> Any:
    if value is None:
        return None
    kind = column.type.python_type
    if kind is datetime:
        return datetime.fromisoformat(value)
    if issubclass(kind, Enum):
        member_of: Callable[[Any], Enum] = kind
        return member_of(value)
    return value


# =============================================================================
# Dump
# =============================================================================


def dump(args: argparse.Namespace) -> int:
    """Export every NeoZen table to JSON: a backup, secrets included."""
    output_path = Path(args.output) if args.output else None

    async def run(session: AsyncSession) -> int:
        tables = {
            table.name: [
                {key: _dumped(value) for key, value in row.items()}
                for row in (await session.execute(select(table))).mappings()
            ]
            for table in _tables()
        }
        data = {
            "version": DUMP_VERSION,
            "exported_at": datetime.now(UTC).isoformat(),
            "tables": tables,
        }
        text = json.dumps(data, indent=2)
        if output_path:
            # Password hashes and TOTP seeds: for the owner's eyes only.
            output_path.touch(mode=0o600)
            output_path.chmod(0o600)
            output_path.write_text(text)
            rows = sum(map(len, tables.values()))
            print(f"Dumped {rows} rows from {len(tables)} tables to {output_path}")
        else:
            print(text)
        return 0

    return in_session(run)


# =============================================================================
# Restore
# =============================================================================


async def _restore_table(
    session: AsyncSession, table: Table, rows: list[dict[str, Any]]
) -> int:
    """Insert the rows whose primary key isn't there yet."""
    key = list(table.primary_key.columns)
    added = 0
    for row in rows:
        values = {
            c.name: _loaded(c, row[c.name]) for c in table.columns if c.name in row
        }
        there = select(*key).where(*(c == values[c.name] for c in key))
        if (await session.execute(there)).first() is None:
            await session.execute(insert(table).values(values))
            added += 1
    return added


def _unusable_secrets(subjects: list[dict[str, Any]]) -> list[str]:
    """What the CSV import also refuses: a password that isn't a hash, say."""
    from neozen.core.crypto import is_password_hash  # ruff: ignore[import-outside-top-level]
    from neozen.core.factors.totp import is_usable_totp_secret  # ruff: ignore[import-outside-top-level]

    problems = []
    for subject in subjects:
        if (hashed := subject.get("hashed_password")) and not is_password_hash(hashed):
            problems.append(f"{subject['id']}: hashed_password is not a hash")
        if (secret := subject.get("totp_secret")) and not is_usable_totp_secret(secret):
            problems.append(f"{subject['id']}: totp_secret is not usable")
    return problems


def _team_roles(dumped: dict[str, Any]) -> int:
    """Roles in a team, which 0.15 removed, held or offered by an invitation:
    only their owner knows whether each is an organization's or a
    resource's, and which."""
    return sum(
        str(row.get("scope_type")).lower() == "team"
        for table in ("role_assignments", "group_role_assignments", "invitation_grants")
        for row in dumped.get(table, [])
    )


def _expire_roles_of_groups(dumped: dict[str, Any]) -> int:
    """A dump of 0.13, whose roles of groups gave nothing: restored, they would.

    They come back expired, as the upgrade leaves them, for an administrator
    to renew.
    """
    before = [
        row
        for row in dumped.get("group_role_assignments", [])
        if "expires_at" not in row
    ]
    expired = datetime.now(UTC).isoformat()
    for row in before:
        row["expires_at"] = expired
    return len(before)


def restore(args: argparse.Namespace) -> int:
    """Restore a dump, adding the rows the database doesn't have."""
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: file not found: {input_path}", file=sys.stderr)
        return 1

    try:
        data = json.loads(input_path.read_text())
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON: {e}", file=sys.stderr)
        return 1

    if data.get("version") not in _READABLE_VERSIONS:
        print(
            f"Error: unsupported dump version: {data.get('version')}", file=sys.stderr
        )
        return 1
    dumped = data["tables"] if data["version"] == DUMP_VERSION else data
    if problems := _unusable_secrets(dumped.get("subjects", [])):
        print(
            "Error: nothing restored, these secrets can't be used:\n  "
            + "\n  ".join(problems),
            file=sys.stderr,
        )
        return 1
    if teams := _team_roles(dumped):
        print(
            f"Error: nothing restored, {teams} roles are in a team scope, which "
            "NeoZen 0.15 removed: convert them in the dump to organization or "
            "resource scopes, or restore it on 0.14 and convert them there",
            file=sys.stderr,
        )
        return 1
    expired = _expire_roles_of_groups(dumped)

    async def run(session: AsyncSession) -> int:
        added = {
            table.name: await _restore_table(session, table, dumped[table.name])
            for table in _tables()
            if table.name in dumped
        }
        await session.commit()
        print(
            f"Restored {sum(added.values())} new rows in {len(added)} tables "
            "(rows already there skipped)"
        )
        if expired:
            print(
                f"{expired} roles of groups from before 0.14 restored expired: "
                "renew those that should count"
            )
        return 0

    return in_session(run)


# =============================================================================
# Populate (test data generation)
# =============================================================================


_FIRST_NAMES = [
    "alice",
    "bob",
    "carol",
    "dave",
    "eve",
    "frank",
    "grace",
    "henry",
    "iris",
    "jack",
    "kate",
    "leo",
    "mia",
    "noah",
    "olivia",
    "peter",
]
_LAST_NAMES = [
    "smith",
    "jones",
    "brown",
    "wilson",
    "taylor",
    "davies",
    "evans",
    "thomas",
    "roberts",
    "walker",
    "wright",
    "white",
    "edwards",
    "hughes",
]


def _random_user(index: int) -> dict[str, Any]:
    first = _FIRST_NAMES[index % len(_FIRST_NAMES)]
    last = _LAST_NAMES[(index // len(_FIRST_NAMES)) % len(_LAST_NAMES)]
    suffix = secrets.token_hex(3)
    return {
        "id": f"subj_{secrets.token_hex(12)}",
        "email": f"{first}.{last}.{suffix}@example.com",
        "username": f"{first}{last}{suffix}",
    }


async def _populate_users(session: AsyncSession, count: int) -> int:
    from pwdlib import PasswordHash  # ruff: ignore[import-outside-top-level]

    from neozen.storage.sqlalchemy import SubjectRepository  # ruff: ignore[import-outside-top-level]

    repo = SubjectRepository(session=session)
    hasher = PasswordHash.recommended()
    default_hash = hasher.hash("password123")

    for i in range(count):
        user = _random_user(i)
        await repo.create(
            id=user["id"],
            email=user["email"],
            username=user["username"],
            hashed_password=default_hash,
            is_active=True,
            is_verified=True,
        )
    await session.commit()
    return count


def populate(args: argparse.Namespace) -> int:
    """Generate test data (fake users)."""
    count = args.count
    if not args.yes:
        answer = input(
            f"Add {count} users with the password 'password123' to this "
            "database? [y/N] "
        )
        if answer.strip().lower() not in {"y", "yes"}:
            print("Nothing added.", file=sys.stderr)
            return 1

    async def run(session: AsyncSession) -> int:
        created = await _populate_users(session, count)
        print(f"Created {created} test users with password 'password123'")
        return 0

    return in_session(run)
