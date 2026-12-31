"""Phase 4 File Integrity Monitoring (FIM) Policies, Baselines & Events Tables.

Revision ID: 20261231_0015
Revises: 20261231_0014
Create Date: 2026-12-31 22:30:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20261231_0015"
down_revision = "20261231_0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "fim_policies" not in existing:
        op.create_table(
            "fim_policies",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("policy_name", sa.String(length=100), nullable=False, unique=True),
            sa.Column("os_target", sa.String(length=24), nullable=False),
            sa.Column("watch_paths_json", sa.Text(), nullable=False),
            sa.Column("exclusions_json", sa.Text(), nullable=False),
            sa.Column("debounce_seconds", sa.Integer(), nullable=False),
            sa.Column("require_baseline_approval", sa.Boolean(), nullable=False),
            sa.Column("is_enabled", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "fim_baseline_entries" not in existing:
        op.create_table(
            "fim_baseline_entries",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column(
                "policy_id",
                sa.String(length=36),
                sa.ForeignKey("fim_policies.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("hostname", sa.String(length=128), nullable=False),
            sa.Column("file_path", sa.String(length=400), nullable=False),
            sa.Column("sha256_hash", sa.String(length=64), nullable=False),
            sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
            sa.Column("file_mode", sa.String(length=32), nullable=False),
            sa.Column("owner_identity", sa.String(length=80), nullable=False),
            sa.Column("approval_status", sa.String(length=24), nullable=False),
            sa.Column("baseline_version", sa.Integer(), nullable=False),
            sa.Column("approved_by_user_id", sa.String(length=36), nullable=True),
            sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("policy_id", "hostname", "file_path", name="uq_fim_policy_host_path"),
        )
        op.create_index("ix_fim_baseline_policy", "fim_baseline_entries", ["policy_id"])
        op.create_index("ix_fim_baseline_host", "fim_baseline_entries", ["hostname"])

    if "fim_change_events" not in existing:
        op.create_table(
            "fim_change_events",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column(
                "policy_id",
                sa.String(length=36),
                sa.ForeignKey("fim_policies.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("hostname", sa.String(length=128), nullable=False),
            sa.Column("file_path", sa.String(length=400), nullable=False),
            sa.Column("change_type", sa.String(length=32), nullable=False),
            sa.Column("prev_sha256", sa.String(length=64), nullable=True),
            sa.Column("new_sha256", sa.String(length=64), nullable=True),
            sa.Column("prev_mode", sa.String(length=32), nullable=True),
            sa.Column("new_mode", sa.String(length=32), nullable=True),
            sa.Column("prev_owner", sa.String(length=80), nullable=True),
            sa.Column("new_owner", sa.String(length=80), nullable=True),
            sa.Column("severity", sa.String(length=16), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False),
            sa.Column("dedup_key", sa.String(length=64), nullable=False),
            sa.Column("occurrence_count", sa.Integer(), nullable=False),
            sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("approved_by_user_id", sa.String(length=36), nullable=True),
        )
        op.create_index("ix_fim_change_host", "fim_change_events", ["hostname"])
        op.create_index("ix_fim_change_type", "fim_change_events", ["change_type"])
        op.create_index("ix_fim_change_sev", "fim_change_events", ["severity"])
        op.create_index("ix_fim_change_status", "fim_change_events", ["status"])
        op.create_index("ix_fim_change_dedup", "fim_change_events", ["dedup_key", "last_seen_at"])


def downgrade() -> None:
    op.drop_table("fim_change_events")
    op.drop_table("fim_baseline_entries")
    op.drop_table("fim_policies")
