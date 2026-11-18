"""Bulk import/export operations for the admin console.

Supports CSV-based bulk subject operations:
- Export: serialize all subjects to CSV
- Import: parse a CSV, validate each row, optionally dry-run, then create
- Detailed result reporting (per-row status, errors, summary counts)

`import_subjects` takes the rows themselves, for an application moving
its users to NeoZen: password hashes kept as they are, roles assigned,
and the application's own key mapped to each subject's id.

The operations are framework-agnostic — they work on file-like objects
and dict iterables, so they can be wired into any web framework's
upload/download flow.
"""

from __future__ import annotations

import contextlib
import csv
import io
import re
import typing
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from advanced_alchemy.exceptions import RepositoryError
from pwdlib.exceptions import HasherNotAvailable
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy.exc import SQLAlchemyError

from neozen.admin.auth import AdminUser, require_power_to_grant
from neozen.admin.services import AdminService, LastSuperadminError
from neozen.core.crypto import FlaskSecurityHasher
from neozen.storage.base import DoesNotExist
from neozen.storage.sqlalchemy.models import Subject

# =============================================================================
# Result types
# =============================================================================


class BulkRowStatus(StrEnum):
    """Status of a single row in a bulk operation."""

    CREATED = "created"
    UPDATED = "updated"
    SKIPPED = "skipped"
    FAILED = "failed"


@dataclass(frozen=True)
class BulkRowResult:
    """Result of processing a single row."""

    row_number: int  # 1-based, header is row 0
    status: BulkRowStatus
    email: str | None = None
    subject_id: str | None = None
    error: str | None = None
    key: str | None = None  # the application's own key for the row


@dataclass
class BulkImportResult:
    """Aggregate result of a bulk import."""

    total_rows: int = 0
    created: int = 0
    updated: int = 0
    skipped: int = 0
    failed: int = 0
    rows: list[BulkRowResult] = field(default_factory=list)
    dry_run: bool = False

    def add(self, result: BulkRowResult) -> None:
        self.rows.append(result)
        self.total_rows += 1
        if result.status == BulkRowStatus.CREATED:
            self.created += 1
        elif result.status == BulkRowStatus.UPDATED:
            self.updated += 1
        elif result.status == BulkRowStatus.SKIPPED:
            self.skipped += 1
        elif result.status == BulkRowStatus.FAILED:
            self.failed += 1

    @property
    def has_failures(self) -> bool:
        return self.failed > 0

    @property
    def subject_ids(self) -> dict[str, str]:
        """The application's key to the subject's id, for rows with both.

        Existing subjects are in it too, so a second run gives the whole
        mapping. A dry run has no id for the subjects it would create.
        """
        return {
            row.key: row.subject_id
            for row in self.rows
            if row.key is not None
            and row.subject_id is not None
            and row.status != BulkRowStatus.FAILED
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "total_rows": self.total_rows,
            "created": self.created,
            "updated": self.updated,
            "skipped": self.skipped,
            "failed": self.failed,
            "dry_run": self.dry_run,
            "has_failures": self.has_failures,
            "rows": [
                {
                    "row_number": r.row_number,
                    "status": r.status.value,
                    "email": r.email,
                    "subject_id": r.subject_id,
                    "error": r.error,
                    "key": r.key,
                }
                for r in self.rows
            ],
        }


# =============================================================================
# CSV format
# =============================================================================


# Required columns for import
REQUIRED_COLUMNS = ("email",)
# Optional columns recognized on import (others are ignored). A password
# hash is kept as it is, for a new subject only: it must be one NeoZen can
# verify (argon2, bcrypt, or a Flask-Security hash). Roles must exist;
# separate them with commas or spaces.
OPTIONAL_COLUMNS = (
    "username",
    "is_active",
    "is_verified",
    "hashed_password",
    "roles",
    "key",
)
# Columns produced by export
EXPORT_COLUMNS = (
    "id",
    "email",
    "username",
    "is_active",
    "is_verified",
    "created_at",
)


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


def _parse_bool(value: str | bool) -> bool:  # ruff: ignore[boolean-type-hint-positional-argument]
    """Parse a CSV cell as a boolean."""
    if isinstance(value, bool):
        return value
    lowered = value.strip().lower()
    if lowered in {"true", "yes", "y", "1", "t"}:
        return True
    if lowered in {"false", "no", "n", "0", "f"}:
        return False
    msg = f"Invalid boolean value: {value!r}"
    raise ValueError(msg)


def validate_row(row: Mapping[str, typing.Any]) -> tuple[str, dict[str, typing.Any]]:
    """Validate a CSV row and return (email, normalized fields).

    Raises ValueError with a descriptive message on validation failure.
    """
    email = str(row.get("email") or "").strip().lower()
    if not email:
        msg = "email is required"
        raise ValueError(msg)
    if not _EMAIL_RE.match(email):
        msg = f"invalid email: {email!r}"
        raise ValueError(msg)

    username_raw = str(row.get("username") or "").strip()
    username: str | None = username_raw or None
    if username and not _USERNAME_RE.match(username):
        msg = f"invalid username: {username!r}"
        raise ValueError(msg)

    fields: dict[str, typing.Any] = {"email": email, "username": username}
    # A column the file doesn't have says nothing about an existing subject:
    # renaming users mustn't reactivate them. New subjects get the model's
    # defaults.
    if row.get("is_active") not in {None, ""}:
        fields["is_active"] = _parse_bool(row["is_active"])
    if row.get("is_verified") not in {None, ""}:
        fields["is_verified"] = _parse_bool(row["is_verified"])
    if hashed_password := str(row.get("hashed_password") or "").strip():
        # Stored as it is: a password in plain text would stay one.
        if not _is_password_hash(hashed_password):
            msg = "hashed_password is not a password hash NeoZen can verify"
            raise ValueError(msg)
        fields["hashed_password"] = hashed_password
    if roles := _role_names(row):
        fields["roles"] = roles
    return email, fields


def _role_names(row: Mapping[str, typing.Any]) -> list[str]:
    roles = row.get("roles") or ()
    if isinstance(roles, str):
        roles = re.split(r"[,\s]+", roles.strip())
    return [role for role in roles if role]


def _is_password_hash(value: str) -> bool:
    """Whether a hasher the password factor can use recognizes `value`."""
    hashers: list[typing.Any] = [Argon2Hasher, FlaskSecurityHasher]
    with contextlib.suppress(HasherNotAvailable):  # bcrypt: neozen[password]
        from pwdlib.hashers.bcrypt import BcryptHasher  # ruff: ignore[import-outside-top-level]

        hashers.append(BcryptHasher)
    return any(hasher.identify(value) for hasher in hashers)


# =============================================================================
# Export
# =============================================================================


def _cell(value: str) -> str:
    """A value a spreadsheet won't run as a formula (CSV injection)."""
    return f"'{value}" if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


async def export_subjects_to_csv(
    service: AdminService,
    output: io.TextIOBase | None = None,
) -> str:
    """Export all subjects to CSV format.

    Args:
        service: The admin service.
        output: Optional file-like object to write to. If None,
            returns the CSV as a string.

    Returns:
        The CSV string (also written to `output` if provided).
    """
    buffer = output if output is not None else io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(EXPORT_COLUMNS))
    writer.writeheader()

    subjects = await service.list_subjects(limit=None)
    for subject in subjects:
        writer.writerow({
            "id": subject.id,
            "email": _cell(subject.email),
            "username": _cell(subject.username or ""),
            "is_active": "true" if subject.is_active else "false",
            "is_verified": "true" if subject.is_verified else "false",
            "created_at": (
                subject.created_at.isoformat() if subject.created_at else ""
            ),
        })

    if isinstance(buffer, io.StringIO):
        return buffer.getvalue()
    return ""


# =============================================================================
# Import
# =============================================================================


async def import_subjects_from_csv(
    service: AdminService,
    csv_text: str | io.TextIOBase,
    *,
    dry_run: bool = False,
    update_existing: bool = False,
    admin: AdminUser | None = None,
) -> BulkImportResult:
    """Import subjects from CSV.

    Args:
        service: The admin service.
        csv_text: CSV content (string or file-like).
        dry_run: If True, validate everything but don't actually create.
        update_existing: If True, update existing subjects (matched by
            email). If False, existing subjects are reported as SKIPPED.
        admin: The console admin importing, if any: see `import_subjects`.

    Returns:
        A `BulkImportResult` with per-row status and counts.
    """
    if isinstance(csv_text, str):
        reader = csv.DictReader(io.StringIO(csv_text))
    else:
        reader = csv.DictReader(csv_text)

    result = BulkImportResult(dry_run=dry_run)

    # Validate headers
    if reader.fieldnames is None:
        return result
    field_set = {f.strip().lower() for f in reader.fieldnames}
    for col in REQUIRED_COLUMNS:
        if col not in field_set:
            row_result = BulkRowResult(
                row_number=0,
                status=BulkRowStatus.FAILED,
                error=f"missing required column: {col}",
            )
            result.add(row_result)
            return result

    rows = ({(k or "").strip().lower(): v for k, v in row.items()} for row in reader)
    return await import_subjects(
        service, rows, dry_run=dry_run, update_existing=update_existing, admin=admin
    )


async def import_subjects(
    service: AdminService,
    rows: Iterable[Mapping[str, typing.Any]],
    *,
    dry_run: bool = False,
    update_existing: bool = False,
    admin: AdminUser | None = None,
) -> BulkImportResult:
    """Import subjects from rows with the columns of the CSV import.

    For an application moving its users to NeoZen: each row has an
    ``email`` and optionally ``username``, ``is_active``, ``is_verified``,
    ``hashed_password``, ``roles`` (names, or a string of them) and
    ``key``, the application's own id for the user. A subject that
    exists, matched by email, is skipped (or updated, with
    ``update_existing``), so the import can run again. A row repeating
    an earlier row's email or key fails. `BulkImportResult.subject_ids`
    maps the keys to the subjects' ids. Nothing is committed: the caller
    commits the session.

    An ``admin`` importing from the console must hold the power to grant
    every role the rows name (`require_power_to_grant`), checked before
    any row is written, and is recorded as granting them. Without one,
    the caller (an application's own migration) may grant any role.

    Raises:
        PermissionDeniedException: ``admin`` may not grant one of the roles.
    """
    rows = list(rows)
    if admin is not None:
        for role in sorted({role for row in rows for role in _role_names(row)}):
            await require_power_to_grant(service, admin, role)
    result = BulkImportResult(dry_run=dry_run)
    first_rows: dict[tuple[str, str], int] = {}
    for row_index, row in enumerate(rows, start=1):
        outcome = await _row_outcome(
            service,
            row,
            row_index,
            first_rows,
            update_existing=update_existing,
            dry_run=dry_run,
            granted_by=admin.id if admin else None,
        )
        result.add(outcome)
    return result


async def _row_outcome(
    service: AdminService,
    row: Mapping[str, typing.Any],
    row_index: int,
    first_rows: dict[tuple[str, str], int],
    *,
    update_existing: bool,
    dry_run: bool,
    granted_by: str | None,
) -> BulkRowResult:
    key = str(row["key"]) if row.get("key") not in {None, ""} else None
    try:
        email, fields = validate_row(row)
    except ValueError as e:
        return BulkRowResult(
            row_number=row_index,
            status=BulkRowStatus.FAILED,
            email=row.get("email"),
            error=str(e),
            key=key,
        )

    def outcome(
        status: BulkRowStatus, subject_id: str | None = None, error: str | None = None
    ) -> BulkRowResult:
        return BulkRowResult(
            row_number=row_index,
            status=status,
            email=email,
            subject_id=subject_id,
            error=error,
            key=key,
        )

    roles = fields.pop("roles", [])
    if error := await _conflict(service, email, key, roles, row_index, first_rows):
        return outcome(BulkRowStatus.FAILED, error=error)

    existing = None
    with contextlib.suppress(DoesNotExist):
        existing = await service.subject_repo.get_one_by(email=email)

    if existing is not None and not update_existing:
        return outcome(BulkRowStatus.SKIPPED, existing.id, "subject already exists")
    status = BulkRowStatus.UPDATED if existing else BulkRowStatus.CREATED
    if dry_run:
        return outcome(status, existing.id if existing else None)

    try:
        # A savepoint per row: a failed one leaves the session usable.
        async with service.session.begin_nested():
            subject_id = await _write(service, existing, fields, roles, granted_by)
    except (RepositoryError, SQLAlchemyError, LastSuperadminError) as e:
        verb = "update" if existing else "create"
        return outcome(BulkRowStatus.FAILED, error=f"{verb} failed: {e}")
    return outcome(status, subject_id)


async def _conflict(
    service: AdminService,
    email: str,
    key: str | None,
    roles: list[str],
    row_index: int,
    first_rows: dict[tuple[str, str], int],
) -> str | None:
    """Why the row can't be imported, beyond its own fields, if it can't."""
    for column, value in (("email", email), ("key", key)):
        if value is None:
            continue
        if (first := first_rows.setdefault((column, value), row_index)) != row_index:
            return f"same {column} as row {first}"
    for role in roles:
        if not await service.role_repo.exists(name=role):
            return f"unknown role: {role!r}"
    return None


async def _write(
    service: AdminService,
    existing: Subject | None,
    fields: dict[str, typing.Any],
    roles: list[str],
    granted_by: str | None,
) -> str:
    # An existing subject keeps its password.
    hashed_password = fields.pop("hashed_password", None)
    if existing is not None:
        subject = await service.update_subject(existing.id, **fields)
    else:
        subject = await service.create_subject(**fields, password=hashed_password)
    for role in roles:
        await service.assign_role_to_subject(subject.id, role, granted_by=granted_by)
    return subject.id


__all__ = [
    "EXPORT_COLUMNS",
    "OPTIONAL_COLUMNS",
    "REQUIRED_COLUMNS",
    "BulkImportResult",
    "BulkRowResult",
    "BulkRowStatus",
    "export_subjects_to_csv",
    "import_subjects",
    "import_subjects_from_csv",
    "validate_row",
]
