"""Add delegated ``tenant_admin`` flag to ``tenant_membership``.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add ``tenant_admin`` boolean column with safe server default ``false``."""
    op.add_column(
        "tenant_membership",
        sa.Column(
            "tenant_admin",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade() -> None:
    """Drop ``tenant_admin`` column from ``tenant_membership``."""
    op.drop_column("tenant_membership", "tenant_admin")
