"""Phase 17A: Envelope-wrap DEKs and encrypt User.mfa_secret at rest with AES-256-GCM.

Revision ID: 20261230_0013
Revises: 20261225_0012
Create Date: 2026-12-30 16:40:00
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.orm import Session

from app.core.mfa_crypto import migrate_legacy_unwrapped_deks, migrate_plaintext_mfa_secrets

revision = "20261230_0013"
down_revision = "20261225_0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.alter_column(
            "mfa_secret",
            existing_type=sa.String(length=64),
            type_=sa.String(length=512),
            existing_nullable=True,
        )

    with op.batch_alter_table("encryption_key_versions") as batch_op:
        batch_op.alter_column(
            "wrapped_key_b64",
            existing_type=sa.String(length=255),
            type_=sa.Text(),
            existing_nullable=False,
        )

    bind = op.get_bind()
    session = Session(bind=bind)
    try:
        migrate_legacy_unwrapped_deks(session)
        migrate_plaintext_mfa_secrets(session)
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def downgrade() -> None:
    raise RuntimeError(
        "Phase 17A security policy forbids automatic downgrade of encrypted MFA secrets "
        "or wrapped DEKs back to plaintext. Restore from pre-migration backup if required."
    )
