"""Phase 9 Enterprise GRC, Zero Trust, Cryptography, Privacy, Observability & DR.

Revision ID: 20261225_0009
Revises: 20261225_0008
Create Date: 2026-12-26 17:00:00+00:00
"""

from collections.abc import Sequence

from alembic import op

from app.core.database import Base
from app.models import enterprise_grc  # noqa: F401

revision: str = "20261225_0009"
down_revision: str | Sequence[str] | None = "20261225_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PHASE9_TABLES: tuple[str, ...] = (
    "compliance_frameworks",
    "compliance_requirements",
    "compliance_controls",
    "control_mappings",
    "control_assessments",
    "control_evidence_links",
    "compliance_exceptions",
    "compliance_findings",
    "regulatory_obligations",
    "regulatory_report_drafts",
    "enterprise_risks",
    "risk_assessments",
    "risk_treatments",
    "risk_acceptances",
    "security_policies",
    "security_policy_versions",
    "policy_approvals",
    "access_requests",
    "access_reviews",
    "privileged_access_grants",
    "service_account_inventory",
    "secret_metadata",
    "encryption_key_versions",
    "evidence_encryption_metadata",
    "audit_checkpoints",
    "evidence_anchor_records",
    "data_classifications",
    "data_processing_inventory",
    "privacy_assessments",
    "privacy_requests",
    "retention_policy_versions",
    "retention_execution_records",
    "enterprise_assets",
    "vulnerability_remediation_records",
    "configuration_baselines",
    "configuration_drift_findings",
    "service_level_objectives",
    "operational_alerts",
    "backup_jobs",
    "backup_artifacts",
    "backup_verifications",
    "restore_requests",
    "restore_executions",
    "recovery_plans",
    "recovery_drills",
    "business_impact_assessments",
    "third_party_risks",
    "security_scan_runs",
    "sbom_artifacts",
    "control_test_results",
)


def upgrade() -> None:
    bind = op.get_bind()
    for tbl_name in PHASE9_TABLES:
        Base.metadata.tables[tbl_name].create(bind=bind, checkfirst=True)


def downgrade() -> None:
    for tbl_name in reversed(PHASE9_TABLES):
        op.drop_table(tbl_name)
