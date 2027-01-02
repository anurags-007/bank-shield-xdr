"""Multi-tenant organization isolation, OCSF schema columns, PostgreSQL RLS, and distributed tables.

Revision ID: 20270102_0019
Revises: 20270101_0018
Create Date: 2027-01-02 08:00:00
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "20270102_0019"
down_revision: str | None = "20270101_0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_TABLES = (
    "users",
    "endpoint_agents",
    "security_events",
    "security_alerts",
    "detection_rules",
    "threat_indicators",
    "incidents",
    "asset_profiles",
    "asset_vulnerability_findings",
    "forensic_evidence",
    "saved_hunt_queries",
    "audit_logs",
)


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="ACTIVE", nullable=False),
        sa.Column("plan_tier", sa.String(length=32), server_default="ENTERPRISE_LAB", nullable=False),
        sa.Column("retention_days", sa.Integer(), server_default="90", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug"),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    org_tbl = sa.table(
        "organizations",
        sa.column("id", sa.String(36)),
        sa.column("slug", sa.String(64)),
        sa.column("name", sa.String(160)),
        sa.column("status", sa.String(24)),
        sa.column("plan_tier", sa.String(32)),
        sa.column("retention_days", sa.Integer()),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    op.bulk_insert(
        org_tbl,
        [
            {
                "id": "default-org",
                "slug": "default",
                "name": "BANK-SHIELD Default Lab Organization",
                "status": "ACTIVE",
                "plan_tier": "ENTERPRISE_LAB",
                "retention_days": 90,
                "created_at": datetime.now(UTC),
            }
        ],
    )

    for tbl in _TENANT_TABLES:
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.add_column(
                sa.Column(
                    "org_id",
                    sa.String(length=36),
                    server_default="default-org",
                    nullable=False,
                )
            )
            batch_op.create_index(f"ix_{tbl}_org_id", ["org_id"], unique=False)

    with op.batch_alter_table("security_events") as batch_op:
        batch_op.add_column(sa.Column("ocsf_class_uid", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("ocsf_category_uid", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("ocsf_version", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("ocsf_json", sa.Text(), nullable=True))
        batch_op.create_index(
            "ix_security_events_ocsf_class_uid", ["ocsf_class_uid"], unique=False
        )

    op.create_table(
        "saved_investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), server_default="default-org", nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("query_params_json", sa.Text(), server_default="{}", nullable=False),
        sa.Column("findings_summary_json", sa.Text(), server_default="{}", nullable=False),
        sa.Column("status", sa.String(length=24), server_default="OPEN", nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_saved_investigations_org_id", "saved_investigations", ["org_id"])

    op.create_table(
        "search_index_outbox",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), server_default="default-org", nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("index_name", sa.String(length=160), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="PENDING", nullable=False),
        sa.Column("retry_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_search_outbox_org_status", "search_index_outbox", ["org_id", "status"])
    op.create_index("ix_search_index_outbox_event_id", "search_index_outbox", ["event_id"])

    op.create_table(
        "distributed_worker_heartbeats",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("worker_id", sa.String(length=80), nullable=False),
        sa.Column("worker_type", sa.String(length=32), server_default="RUST_WORKER", nullable=False),
        sa.Column("status", sa.String(length=24), server_default="LIVE", nullable=False),
        sa.Column("rule_cache_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("events_processed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("alerts_emitted", sa.Integer(), server_default="0", nullable=False),
        sa.Column("dedup_suppressed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("watermark_epoch_s", sa.Integer(), server_default="0", nullable=False),
        sa.Column("queue_depth", sa.Integer(), server_default="0", nullable=False),
        sa.Column("metadata_json", sa.Text(), server_default="{}", nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("worker_id"),
    )
    op.create_index(
        "ix_distributed_worker_heartbeats_worker_id",
        "distributed_worker_heartbeats",
        ["worker_id"],
        unique=True,
    )

    if bind.dialect.name == "postgresql":
        rls_tables = (*_TENANT_TABLES, "saved_investigations", "search_index_outbox")
        for tbl in rls_tables:
            op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;")
            op.execute(f"DROP POLICY IF EXISTS bsx_org_isolation_{tbl} ON {tbl};")
            op.execute(
                f"""
                CREATE POLICY bsx_org_isolation_{tbl} ON {tbl}
                USING (
                    current_setting('app.current_org_id', true) IS NULL
                    OR current_setting('app.current_org_id', true) = ''
                    OR current_setting('app.current_org_id', true) = '*'
                    OR org_id = current_setting('app.current_org_id', true)
                )
                WITH CHECK (
                    current_setting('app.current_org_id', true) IS NULL
                    OR current_setting('app.current_org_id', true) = ''
                    OR current_setting('app.current_org_id', true) = '*'
                    OR org_id = current_setting('app.current_org_id', true)
                );
                """
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for tbl in (*_TENANT_TABLES, "saved_investigations", "search_index_outbox"):
            op.execute(f"DROP POLICY IF EXISTS bsx_org_isolation_{tbl} ON {tbl};")
            op.execute(f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY;")

    op.drop_table("distributed_worker_heartbeats")
    op.drop_table("search_index_outbox")
    op.drop_table("saved_investigations")

    with op.batch_alter_table("security_events") as batch_op:
        batch_op.drop_index("ix_security_events_ocsf_class_uid")
        batch_op.drop_column("ocsf_json")
        batch_op.drop_column("ocsf_version")
        batch_op.drop_column("ocsf_category_uid")
        batch_op.drop_column("ocsf_class_uid")

    for tbl in reversed(_TENANT_TABLES):
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.drop_index(f"ix_{tbl}_org_id")
            batch_op.drop_column("org_id")

    op.drop_index("ix_organizations_slug", table_name="organizations")
    op.drop_table("organizations")
