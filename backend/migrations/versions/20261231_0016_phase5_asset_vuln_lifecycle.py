"""Phase 5 Asset Profiles, Advisories & Vulnerability Lifecycle Tables.

Revision ID: 20261231_0016
Revises: 20261231_0015
Create Date: 2026-12-31 22:50:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20261231_0016"
down_revision = "20261231_0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "asset_profiles" not in existing:
        op.create_table(
            "asset_profiles",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("hostname", sa.String(length=128), nullable=False, unique=True),
            sa.Column("agent_id", sa.String(length=80), nullable=True),
            sa.Column("os_family", sa.String(length=32), nullable=False),
            sa.Column("os_version", sa.String(length=160), nullable=False),
            sa.Column("asset_criticality", sa.String(length=16), nullable=False),
            sa.Column("exposure_tier", sa.String(length=24), nullable=False),
            sa.Column("business_unit", sa.String(length=80), nullable=False),
            sa.Column("owner", sa.String(length=120), nullable=False),
            sa.Column("sbom_sha256", sa.String(length=64), nullable=True),
            sa.Column("sbom_components_count", sa.Integer(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_asset_profiles_host", "asset_profiles", ["hostname"], unique=True)

    if "vulnerability_advisories" not in existing:
        op.create_table(
            "vulnerability_advisories",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("cve_id", sa.String(length=32), nullable=False, unique=True),
            sa.Column("cwe_id", sa.String(length=32), nullable=False),
            sa.Column("ecosystem", sa.String(length=24), nullable=False),
            sa.Column("package_name", sa.String(length=160), nullable=False),
            sa.Column("vendor_name", sa.String(length=120), nullable=False),
            sa.Column("affected_version_gte", sa.String(length=64), nullable=True),
            sa.Column("affected_version_lt", sa.String(length=64), nullable=True),
            sa.Column("fixed_version", sa.String(length=64), nullable=True),
            sa.Column("cvss_score", sa.Float(), nullable=False),
            sa.Column("cvss_vector", sa.String(length=120), nullable=False),
            sa.Column("epss_score", sa.Float(), nullable=False),
            sa.Column("is_kev", sa.Boolean(), nullable=False),
            sa.Column("kev_date_added", sa.String(length=24), nullable=True),
            sa.Column("source_feed", sa.String(length=48), nullable=False),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("remediation", sa.Text(), nullable=False),
            sa.Column("patch_available", sa.Boolean(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_vuln_adv_cve", "vulnerability_advisories", ["cve_id"], unique=True)
        op.create_index("ix_vuln_adv_pkg", "vulnerability_advisories", ["package_name"])
        op.create_index("ix_vuln_adv_eco", "vulnerability_advisories", ["ecosystem"])

    if "asset_vulnerability_findings" not in existing:
        op.create_table(
            "asset_vulnerability_findings",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("hostname", sa.String(length=128), nullable=False),
            sa.Column("agent_id", sa.String(length=80), nullable=True),
            sa.Column(
                "advisory_id",
                sa.String(length=36),
                sa.ForeignKey("vulnerability_advisories.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("cve_id", sa.String(length=32), nullable=False),
            sa.Column("package_name", sa.String(length=160), nullable=False),
            sa.Column("installed_version", sa.String(length=80), nullable=False),
            sa.Column("fixed_version", sa.String(length=64), nullable=True),
            sa.Column("asset_criticality", sa.String(length=16), nullable=False),
            sa.Column("priority_score", sa.Float(), nullable=False),
            sa.Column("lifecycle_status", sa.String(length=24), nullable=False),
            sa.Column("remediation_note", sa.Text(), nullable=False),
            sa.Column("status_updated_by", sa.String(length=36), nullable=True),
            sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "hostname",
                "cve_id",
                "package_name",
                "installed_version",
                name="uq_asset_vuln_finding_pkg_ver",
            ),
        )
        op.create_index("ix_avf_host", "asset_vulnerability_findings", ["hostname"])
        op.create_index("ix_avf_cve", "asset_vulnerability_findings", ["cve_id"])
        op.create_index("ix_asset_vuln_status", "asset_vulnerability_findings", ["lifecycle_status"])


def downgrade() -> None:
    op.drop_table("asset_vulnerability_findings")
    op.drop_table("vulnerability_advisories")
    op.drop_table("asset_profiles")
