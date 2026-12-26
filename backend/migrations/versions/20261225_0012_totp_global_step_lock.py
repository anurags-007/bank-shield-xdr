"""Phase 11 security remediation: enforce global monotonic TOTP step lock across purposes.

Revision ID: 20261225_0012
Revises: 20261225_0011
Create Date: 2026-12-26 22:30:00
"""

import sqlalchemy as sa
from alembic import op

revision = "20261225_0012"
down_revision = "20261225_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    uqs = {u["name"] for u in insp.get_unique_constraints("totp_used_steps") if u.get("name")}
    with op.batch_alter_table("totp_used_steps") as batch_op:
        if "uq_totp_used_user_step_purpose" in uqs:
            batch_op.drop_constraint("uq_totp_used_user_step_purpose", type_="unique")
        if "uq_totp_used_user_step" not in uqs:
            batch_op.create_unique_constraint("uq_totp_used_user_step", ["user_id", "time_step"])


def downgrade() -> None:
    with op.batch_alter_table("totp_used_steps") as batch_op:
        batch_op.drop_constraint("uq_totp_used_user_step", type_="unique")
        batch_op.create_unique_constraint(
            "uq_totp_used_user_step_purpose", ["user_id", "time_step", "purpose"]
        )
