"""Invitations can be revoked.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("invitations", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    # The previous version knows only expiry. Without this, dropping the column would make
    # revoked codes valid again.
    op.execute(
        "UPDATE invitations SET expires_at = LEAST(expires_at, revoked_at) "
        "WHERE revoked_at IS NOT NULL"
    )
    op.drop_column("invitations", "revoked_at")
