"""Add registered_by_user_id owner binding to endpoint_agents.

Revision ID: 20261231_0017
Revises: 20261231_0016
Create Date: 2026-12-31 23:59:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261231_0017"
down_revision: str | None = "20261231_0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("endpoint_agents") as batch_op:
        batch_op.add_column(sa.Column("registered_by_user_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_endpoint_agents_owner", ["registered_by_user_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("endpoint_agents") as batch_op:
        batch_op.drop_index("ix_endpoint_agents_owner")
        batch_op.drop_column("registered_by_user_id")
