"""LIVE-first bootstrap state, auth rotation/recovery, and scoped agent enrollment/revocation.

Revision ID: 20270101_0018
Revises: 20261231_0017
Create Date: 2027-01-01 07:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20270101_0018"
down_revision: str | None = "20261231_0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("mfa_recovery_codes_hash_json", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "must_rotate_password",
                sa.Boolean(),
                server_default=sa.text("false"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column("password_updated_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "is_bootstrap_admin",
                sa.Boolean(),
                server_default=sa.text("false"),
                nullable=False,
            )
        )

    op.create_table(
        "system_bootstrap_state",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("setup_completed", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("setup_token_hash", sa.String(length=64), nullable=True),
        sa.Column("setup_token_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("initialized_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("initialized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "mode_namespace", sa.String(length=24), server_default="live", nullable=False
        ),
        sa.ForeignKeyConstraint(["initialized_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    with op.batch_alter_table("endpoint_agents") as batch_op:
        batch_op.add_column(sa.Column("credential_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("credential_version", sa.Integer(), server_default="0", nullable=False)
        )
        batch_op.add_column(
            sa.Column("credential_expires_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("is_revoked", sa.Boolean(), server_default=sa.text("false"), nullable=False)
        )
        batch_op.add_column(sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("revoked_reason", sa.String(length=160), nullable=True))
        batch_op.create_index("ix_endpoint_agents_cred_hash", ["credential_hash"], unique=False)
        batch_op.create_index("ix_endpoint_agents_revoked", ["is_revoked"], unique=False)

    op.create_table(
        "agent_enrollment_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("agent_id_hint", sa.String(length=80), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_by_agent_id", sa.String(length=80), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(
        "ix_agent_enroll_tokens_hash", "agent_enrollment_tokens", ["token_hash"], unique=True
    )
    op.create_index(
        "ix_agent_enroll_tokens_creator",
        "agent_enrollment_tokens",
        ["created_by_user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_agent_enroll_tokens_creator", table_name="agent_enrollment_tokens")
    op.drop_index("ix_agent_enroll_tokens_hash", table_name="agent_enrollment_tokens")
    op.drop_table("agent_enrollment_tokens")

    with op.batch_alter_table("endpoint_agents") as batch_op:
        batch_op.drop_index("ix_endpoint_agents_revoked")
        batch_op.drop_index("ix_endpoint_agents_cred_hash")
        batch_op.drop_column("revoked_reason")
        batch_op.drop_column("revoked_at")
        batch_op.drop_column("is_revoked")
        batch_op.drop_column("credential_expires_at")
        batch_op.drop_column("credential_version")
        batch_op.drop_column("credential_hash")

    op.drop_table("system_bootstrap_state")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("is_bootstrap_admin")
        batch_op.drop_column("password_updated_at")
        batch_op.drop_column("must_rotate_password")
        batch_op.drop_column("mfa_recovery_codes_hash_json")
