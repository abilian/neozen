"""Storage for groups, invitations and email OTP codes

Revision ID: 0_10_group_invitation_otp_stores
Revises: 0_10_unique_links
Create Date: 2026-11-18 14:00:00 UTC

`GroupService`, `InvitationService` and `EmailOTPFactor` get SQL
stores: `groups.created_by`, and the `invitations` and `email_otp_codes`
tables.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_group_invitation_otp_stores"
down_revision: str | None = "0_10_unique_links"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _subject(name: str, *, ondelete: str, nullable: bool) -> sa.Column:
    return sa.Column(
        name,
        sa.String(64),
        sa.ForeignKey("subjects.id", ondelete=ondelete),
        nullable=nullable,
    )


def upgrade() -> None:
    """Add what is missing (the baseline creates it all)."""
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    if "created_by" not in {c["name"] for c in inspector.get_columns("groups")}:
        with op.batch_alter_table("groups") as batch:
            batch.add_column(sa.Column("created_by", sa.String(64), nullable=True))
            batch.create_foreign_key(
                "fk_groups_created_by_subjects",
                "subjects",
                ["created_by"],
                ["id"],
                ondelete="SET NULL",
            )
    if "invitations" not in tables:
        op.create_table(
            "invitations",
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column("token_hash", sa.String(256), nullable=False, unique=True),
            sa.Column("email", sa.String(320), nullable=False, index=True),
            _subject("invited_by", ondelete="SET NULL", nullable=True),
            sa.Column("group_ids_json", sa.Text(), nullable=False),
            sa.Column("role_names_json", sa.Text(), nullable=False),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, index=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
            _subject("accepted_by", ondelete="SET NULL", nullable=True),
        )
    if "email_otp_codes" not in tables:
        op.create_table(
            "email_otp_codes",
            sa.Column("id", sa.String(64), primary_key=True),
            _subject("subject_id", ondelete="CASCADE", nullable=False),
            sa.Column("code_hash", sa.String(256), nullable=False),
            sa.Column("email", sa.String(320), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("attempts", sa.Integer(), nullable=False),
            sa.Index("ix_email_otp_codes_subject_created", "subject_id", "created_at"),
        )


def downgrade() -> None:
    """Drop them."""
    op.drop_table("email_otp_codes")
    op.drop_table("invitations")
    with op.batch_alter_table("groups") as batch:
        batch.drop_constraint("fk_groups_created_by_subjects", type_="foreignkey")
        batch.drop_column("created_by")
