"""Phase 11 performance indexes and durable async background job table.

Revision ID: 20261225_0011
Revises: 20261225_0010
Create Date: 2026-12-26 22:15:00
"""

from alembic import op
import sqlalchemy as sa

revision = "20261225_0011"
down_revision = "20261225_0010"
branch_labels = None
depends_on = None


def _ensure_index(insp, idx_name: str, table_name: str, cols: list[str]) -> None:
    existing = {i["name"] for i in insp.get_indexes(table_name)}
    if idx_name not in existing:
        op.create_index(idx_name, table_name, cols)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_tables = set(insp.get_table_names())

    if "async_background_jobs" not in existing_tables:
        op.create_table(
            "async_background_jobs",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("job_code", sa.String(length=40), nullable=False, unique=True),
            sa.Column("job_type", sa.String(length=48), nullable=False),
            sa.Column("idempotency_key", sa.String(length=96), nullable=False, unique=True),
            sa.Column("payload_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="PENDING"),
            sa.Column("progress_pct", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="3"),
            sa.Column("backoff_seconds", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("lease_owner", sa.String(length=64), nullable=True),
            sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("dead_letter_reason", sa.String(length=255), nullable=True),
            sa.Column("result_json", sa.Text(), nullable=True),
            sa.Column(
                "created_by_user_id",
                sa.String(length=36),
                sa.ForeignKey("users.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_async_background_jobs_job_code", "async_background_jobs", ["job_code"])
        op.create_index("ix_async_background_jobs_job_type", "async_background_jobs", ["job_type"])
        op.create_index("ix_async_background_jobs_status", "async_background_jobs", ["status"])
        op.create_index(
            "ix_async_jobs_status_retry", "async_background_jobs", ["status", "next_retry_at"]
        )

    _ensure_index(
        insp, "ix_transactions_src_created_at", "transactions", ["source_account_id", "created_at"]
    )
    _ensure_index(
        insp,
        "ix_transactions_dst_created_at",
        "transactions",
        ["destination_account_id", "created_at"],
    )
    _ensure_index(
        insp, "ix_security_events_src_occurred", "security_events", ["source_type", "occurred_at"]
    )
    _ensure_index(
        insp,
        "ix_security_alerts_suppressed_created",
        "security_alerts",
        ["is_suppressed", "created_at"],
    )
    _ensure_index(
        insp, "ix_ledger_entries_acct_created", "ledger_entries", ["ledger_account_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_ledger_entries_acct_created", table_name="ledger_entries")
    op.drop_index("ix_security_alerts_suppressed_created", table_name="security_alerts")
    op.drop_index("ix_security_events_src_occurred", table_name="security_events")
    op.drop_index("ix_transactions_dst_created_at", table_name="transactions")
    op.drop_index("ix_transactions_src_created_at", table_name="transactions")
    op.drop_index("ix_async_jobs_status_retry", table_name="async_background_jobs")
    op.drop_index("ix_async_background_jobs_status", table_name="async_background_jobs")
    op.drop_index("ix_async_background_jobs_job_type", table_name="async_background_jobs")
    op.drop_index("ix_async_background_jobs_job_code", table_name="async_background_jobs")
    op.drop_table("async_background_jobs")
