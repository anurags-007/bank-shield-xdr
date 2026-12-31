"""Phase 2 Live Endpoint Agent Registration, Heartbeat & Host Inventory Tables.

Revision ID: 20261231_0014
Revises: 20261230_0013
Create Date: 2026-12-31 22:15:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20261231_0014"
down_revision = "20261230_0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "endpoint_agents" not in existing:
        op.create_table(
            "endpoint_agents",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("agent_id", sa.String(length=80), nullable=False, unique=True),
            sa.Column("hostname", sa.String(length=128), nullable=False),
            sa.Column("os_family", sa.String(length=32), nullable=False),
            sa.Column("os_version", sa.String(length=160), nullable=False),
            sa.Column("arch", sa.String(length=32), nullable=False),
            sa.Column("agent_version", sa.String(length=48), nullable=False),
            sa.Column("ip_address", sa.String(length=64), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False),
            sa.Column("capabilities_json", sa.Text(), nullable=False),
            sa.Column("collect_modules_json", sa.Text(), nullable=False),
            sa.Column("security_posture_json", sa.Text(), nullable=False),
            sa.Column("resources_json", sa.Text(), nullable=False),
            sa.Column("services_json", sa.Text(), nullable=False),
            sa.Column("uptime_seconds", sa.BigInteger(), nullable=False),
            sa.Column("queue_depth", sa.Integer(), nullable=False),
            sa.Column("forwarded_total", sa.BigInteger(), nullable=False),
            sa.Column("dlq_total", sa.BigInteger(), nullable=False),
            sa.Column(
                "endpoint_inventory_id",
                sa.String(length=36),
                sa.ForeignKey("endpoint_inventory.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_inventory_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_endpoint_agents_agent_id", "endpoint_agents", ["agent_id"], unique=True)
        op.create_index("ix_endpoint_agents_hostname", "endpoint_agents", ["hostname"])
        op.create_index("ix_endpoint_agents_status", "endpoint_agents", ["status"])
        op.create_index("ix_endpoint_agents_last_hb", "endpoint_agents", ["last_heartbeat_at"])

    if "agent_heartbeats" not in existing:
        op.create_table(
            "agent_heartbeats",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("agent_id", sa.String(length=80), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False),
            sa.Column("uptime_seconds", sa.BigInteger(), nullable=False),
            sa.Column("queue_depth", sa.Integer(), nullable=False),
            sa.Column("spool_pending", sa.Integer(), nullable=False),
            sa.Column("forwarded_total", sa.BigInteger(), nullable=False),
            sa.Column("dlq_total", sa.BigInteger(), nullable=False),
            sa.Column("goroutines", sa.Integer(), nullable=False),
            sa.Column("heap_alloc_bytes", sa.BigInteger(), nullable=False),
            sa.Column("cpu_percent_est", sa.Float(), nullable=False),
            sa.Column("memory_used_pct", sa.Float(), nullable=False),
            sa.Column("disk_used_pct", sa.Float(), nullable=False),
            sa.Column("channels_json", sa.Text(), nullable=False),
            sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_agent_heartbeats_agent_id", "agent_heartbeats", ["agent_id"])
        op.create_index("ix_agent_heartbeats_agent_ts", "agent_heartbeats", ["agent_id", "received_at"])

    if "asset_software_packages" not in existing:
        op.create_table(
            "asset_software_packages",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("agent_id", sa.String(length=80), nullable=False),
            sa.Column(
                "endpoint_id",
                sa.String(length=36),
                sa.ForeignKey("endpoint_inventory.id", ondelete="CASCADE"),
                nullable=True,
            ),
            sa.Column("package_name", sa.String(length=160), nullable=False),
            sa.Column("version", sa.String(length=80), nullable=False),
            sa.Column("publisher", sa.String(length=128), nullable=False),
            sa.Column("package_source", sa.String(length=32), nullable=False),
            sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("agent_id", "package_name", "version", name="uq_agent_pkg_ver"),
        )
        op.create_index("ix_asset_sw_agent_id", "asset_software_packages", ["agent_id"])
        op.create_index("ix_asset_sw_pkg", "asset_software_packages", ["package_name"])

    if "asset_process_snapshots" not in existing:
        op.create_table(
            "asset_process_snapshots",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("agent_id", sa.String(length=80), nullable=False),
            sa.Column("pid", sa.Integer(), nullable=False),
            sa.Column("ppid", sa.Integer(), nullable=False),
            sa.Column("process_name", sa.String(length=128), nullable=False),
            sa.Column("executable", sa.String(length=220), nullable=False),
            sa.Column("command_line_redacted", sa.String(length=200), nullable=False),
            sa.Column("username", sa.String(length=80), nullable=False),
            sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_asset_proc_agent", "asset_process_snapshots", ["agent_id"])

    if "asset_network_sockets" not in existing:
        op.create_table(
            "asset_network_sockets",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("agent_id", sa.String(length=80), nullable=False),
            sa.Column("protocol", sa.String(length=16), nullable=False),
            sa.Column("local_addr", sa.String(length=64), nullable=False),
            sa.Column("local_port", sa.Integer(), nullable=False),
            sa.Column("remote_addr", sa.String(length=64), nullable=False),
            sa.Column("remote_port", sa.Integer(), nullable=False),
            sa.Column("state", sa.String(length=24), nullable=False),
            sa.Column("pid", sa.Integer(), nullable=False),
            sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_asset_sock_agent", "asset_network_sockets", ["agent_id"])


def downgrade() -> None:
    op.drop_table("asset_network_sockets")
    op.drop_table("asset_process_snapshots")
    op.drop_table("asset_software_packages")
    op.drop_table("agent_heartbeats")
    op.drop_table("endpoint_agents")
