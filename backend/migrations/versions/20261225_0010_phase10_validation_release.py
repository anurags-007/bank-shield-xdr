"""Phase 10 validation, Ed25519 checkpoint signing, atomic TOTP steps & integration registry.

Revision ID: 20261225_0010
Revises: 20261225_0009
Create Date: 2026-12-26 16:18:00
"""

from alembic import op
import sqlalchemy as sa

revision = "20261225_0010"
down_revision = "20261225_0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("compliance_controls") as batch_op:
        batch_op.add_column(
            sa.Column(
                "technical_status",
                sa.String(length=32),
                nullable=False,
                server_default="IMPLEMENTED_UNVERIFIED",
            )
        )
        batch_op.add_column(
            sa.Column(
                "lab_verification_status",
                sa.String(length=32),
                nullable=False,
                server_default="NOT_VERIFIED",
            )
        )
        batch_op.add_column(
            sa.Column(
                "org_assessment_status",
                sa.String(length=32),
                nullable=False,
                server_default="PENDING_MANUAL_REVIEW",
            )
        )
        batch_op.add_column(
            sa.Column(
                "audit_status",
                sa.String(length=32),
                nullable=False,
                server_default="NOT_AUDITED",
            )
        )
        batch_op.add_column(
            sa.Column(
                "formal_compliance_status",
                sa.String(length=32),
                nullable=False,
                server_default="NOT_CERTIFIED_LAB_ONLY",
            )
        )

    with op.batch_alter_table("audit_checkpoints") as batch_op:
        batch_op.add_column(
            sa.Column(
                "signature_algorithm",
                sa.String(length=32),
                nullable=False,
                server_default="HMAC-SHA256",
            )
        )
        batch_op.add_column(sa.Column("signature_b64", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("public_key_pem", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True))

    with op.batch_alter_table("evidence_anchor_records") as batch_op:
        batch_op.add_column(
            sa.Column(
                "external_worm_status",
                sa.String(length=32),
                nullable=False,
                server_default="NOT_LIVE_VERIFIED",
            )
        )
        batch_op.add_column(sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "totp_used_steps",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("time_step", sa.Integer(), nullable=False),
        sa.Column(
            "purpose", sa.String(length=48), nullable=False, server_default="SENSITIVE_ACTION"
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_id", "time_step", "purpose", name="uq_totp_used_user_step_purpose"),
    )
    op.create_index("ix_totp_used_steps_user_id", "totp_used_steps", ["user_id"])

    op.create_table(
        "integration_registry",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("integration_name", sa.String(length=64), nullable=False, unique=True),
        sa.Column("installed_version", sa.String(length=48), nullable=False),
        sa.Column("deployment_profile", sa.String(length=32), nullable=False),
        sa.Column("configuration_status", sa.String(length=32), nullable=False),
        sa.Column("authentication_status", sa.String(length=32), nullable=False),
        sa.Column("tls_status", sa.String(length=32), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("verification_method", sa.String(length=64), nullable=False),
        sa.Column("test_evidence", sa.String(length=255), nullable=False),
        sa.Column("known_limitations", sa.Text(), nullable=False),
        sa.Column("last_health_check_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_integration_registry_name", "integration_registry", ["integration_name"]
    )
    op.create_index(
        "ix_integration_registry_status", "integration_registry", ["verification_status"]
    )

    op.create_table(
        "security_findings_register",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("finding_code", sa.String(length=32), nullable=False, unique=True),
        sa.Column("affected_component", sa.String(length=96), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("cwe_id", sa.String(length=24), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("preconditions", sa.String(length=255), nullable=False),
        sa.Column("reproduction_summary", sa.Text(), nullable=False),
        sa.Column("security_impact", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("retest_result", sa.String(length=64), nullable=False),
        sa.Column("residual_risk", sa.String(length=255), nullable=False),
        sa.Column("is_release_blocker", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_security_findings_code", "security_findings_register", ["finding_code"]
    )
    op.create_index(
        "ix_security_findings_severity", "security_findings_register", ["severity"]
    )
    op.create_index("ix_security_findings_status", "security_findings_register", ["status"])


def downgrade() -> None:
    op.drop_table("security_findings_register")
    op.drop_table("integration_registry")
    op.drop_table("totp_used_steps")
    with op.batch_alter_table("evidence_anchor_records") as batch_op:
        batch_op.drop_column("verified_at")
        batch_op.drop_column("external_worm_status")
    with op.batch_alter_table("audit_checkpoints") as batch_op:
        batch_op.drop_column("signed_at")
        batch_op.drop_column("public_key_pem")
        batch_op.drop_column("signature_b64")
        batch_op.drop_column("signature_algorithm")
    with op.batch_alter_table("compliance_controls") as batch_op:
        batch_op.drop_column("formal_compliance_status")
        batch_op.drop_column("audit_status")
        batch_op.drop_column("org_assessment_status")
        batch_op.drop_column("lab_verification_status")
        batch_op.drop_column("technical_status")
