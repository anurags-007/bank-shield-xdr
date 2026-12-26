"""Phase 2 Virtual Banking, Double-Entry Ledger, Maker-Checker, and Security Events.

Revision ID: 20261225_0002
Revises: 20261225_0001
Create Date: 2026-12-25 17:35:00+00:00
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261225_0002"
down_revision: str | Sequence[str] | None = "20261225_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "customers",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("customer_code", sa.String(length=32), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("phone_masked", sa.String(length=32), nullable=False),
        sa.Column("pan_masked", sa.String(length=16), nullable=False),
        sa.Column("kyc_status", sa.String(length=24), nullable=False),
        sa.Column("kyc_risk_tier", sa.String(length=16), nullable=False),
        sa.Column("segment", sa.String(length=24), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_customers_customer_code", "customers", ["customer_code"], unique=True)
    op.create_index("ix_customers_email", "customers", ["email"], unique=True)
    op.create_index("ix_customers_user_id", "customers", ["user_id"], unique=False)

    op.create_table(
        "customer_profiles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("customer_id", sa.String(length=36), nullable=False),
        sa.Column("city", sa.String(length=80), nullable=False),
        sa.Column("state", sa.String(length=80), nullable=False),
        sa.Column("occupation", sa.String(length=100), nullable=False),
        sa.Column("monthly_income_paise", sa.BigInteger(), nullable=False),
        sa.Column("declared_source_of_funds", sa.String(length=120), nullable=False),
        sa.Column("is_pep_simulated", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["customer_id"], ["customers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("customer_id"),
    )

    op.create_table(
        "devices",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("customer_id", sa.String(length=36), nullable=False),
        sa.Column("device_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("device_name", sa.String(length=120), nullable=False),
        sa.Column("os_family", sa.String(length=48), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        sa.Column("trust_score", sa.Integer(), nullable=False),
        sa.Column("is_trusted", sa.Boolean(), nullable=False),
        sa.Column("last_ip", sa.String(length=64), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["customer_id"], ["customers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_devices_customer_id", "devices", ["customer_id"], unique=False)
    op.create_index(
        "ix_devices_device_fingerprint", "devices", ["device_fingerprint"], unique=True
    )

    op.create_table(
        "employees",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("employee_code", sa.String(length=32), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column("department", sa.String(length=80), nullable=False),
        sa.Column("role_title", sa.String(length=80), nullable=False),
        sa.Column("branch_code", sa.String(length=24), nullable=False),
        sa.Column("is_privileged", sa.Boolean(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_employees_employee_code", "employees", ["employee_code"], unique=True)
    op.create_index("ix_employees_user_id", "employees", ["user_id"], unique=False)

    op.create_table(
        "bank_accounts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("customer_id", sa.String(length=36), nullable=False),
        sa.Column("account_number", sa.String(length=32), nullable=False),
        sa.Column("ifsc_code", sa.String(length=16), nullable=False),
        sa.Column("account_type", sa.String(length=24), nullable=False),
        sa.Column("currency", sa.String(length=8), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("balance_paise", sa.BigInteger(), nullable=False),
        sa.Column("allow_overdraft", sa.Boolean(), nullable=False),
        sa.Column("daily_limit_paise", sa.BigInteger(), nullable=False),
        sa.Column("single_txn_limit_paise", sa.BigInteger(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(balance_paise >= 0) OR (allow_overdraft = true)",
            name="ck_bank_accounts_nonneg_balance",
        ),
        sa.CheckConstraint("daily_limit_paise > 0", name="ck_bank_accounts_daily_limit_pos"),
        sa.CheckConstraint(
            "single_txn_limit_paise > 0", name="ck_bank_accounts_single_limit_pos"
        ),
        sa.ForeignKeyConstraint(["customer_id"], ["customers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_bank_accounts_account_number", "bank_accounts", ["account_number"], unique=True
    )
    op.create_index("ix_bank_accounts_customer_id", "bank_accounts", ["customer_id"], unique=False)
    op.create_index("ix_bank_accounts_status", "bank_accounts", ["status"], unique=False)

    op.create_table(
        "ledger_accounts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("bank_account_id", sa.String(length=36), nullable=True),
        sa.Column("ledger_code", sa.String(length=64), nullable=False),
        sa.Column("account_name", sa.String(length=150), nullable=False),
        sa.Column("normal_balance", sa.String(length=16), nullable=False),
        sa.Column("balance_paise", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["bank_account_id"], ["bank_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("bank_account_id"),
    )
    op.create_index("ix_ledger_accounts_ledger_code", "ledger_accounts", ["ledger_code"], unique=True)

    op.create_table(
        "beneficiaries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("customer_id", sa.String(length=36), nullable=False),
        sa.Column("beneficiary_name", sa.String(length=150), nullable=False),
        sa.Column("account_number", sa.String(length=32), nullable=False),
        sa.Column("ifsc_code", sa.String(length=16), nullable=False),
        sa.Column("upi_vpa", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("cooling_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approved_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["customer_id"], ["customers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "customer_id", "account_number", name="uq_beneficiaries_customer_account"
        ),
    )
    op.create_index("ix_beneficiaries_customer_id", "beneficiaries", ["customer_id"], unique=False)

    op.create_table(
        "transactions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("txn_reference", sa.String(length=40), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("source_account_id", sa.String(length=36), nullable=False),
        sa.Column("destination_account_id", sa.String(length=36), nullable=False),
        sa.Column("beneficiary_id", sa.String(length=36), nullable=True),
        sa.Column("device_id", sa.String(length=36), nullable=True),
        sa.Column("channel", sa.String(length=24), nullable=False),
        sa.Column("amount_paise", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=8), nullable=False),
        sa.Column("purpose", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("requires_dual_approval", sa.Boolean(), nullable=False),
        sa.Column("required_approval_levels", sa.Integer(), nullable=False),
        sa.Column("current_approval_level", sa.Integer(), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reversed_by_txn_id", sa.String(length=36), nullable=True),
        sa.Column("is_reversal", sa.Boolean(), nullable=False),
        sa.Column("failure_reason", sa.String(length=255), nullable=True),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("synthetic_label", sa.String(length=48), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("amount_paise > 0", name="ck_transactions_amount_pos"),
        sa.CheckConstraint(
            "source_account_id <> destination_account_id", name="ck_transactions_distinct_accounts"
        ),
        sa.ForeignKeyConstraint(["beneficiary_id"], ["beneficiaries.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["destination_account_id"], ["bank_accounts.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["source_account_id"], ["bank_accounts.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_transactions_channel_created", "transactions", ["channel", "created_at"], unique=False
    )
    op.create_index("ix_transactions_created_at", "transactions", ["created_at"], unique=False)
    op.create_index(
        "ix_transactions_created_by_user_id", "transactions", ["created_by_user_id"], unique=False
    )
    op.create_index(
        "ix_transactions_destination_account_id",
        "transactions",
        ["destination_account_id"],
        unique=False,
    )
    op.create_index(
        "ix_transactions_idempotency_key", "transactions", ["idempotency_key"], unique=True
    )
    op.create_index(
        "ix_transactions_source_account_id", "transactions", ["source_account_id"], unique=False
    )
    op.create_index("ix_transactions_status", "transactions", ["status"], unique=False)
    op.create_index(
        "ix_transactions_status_created", "transactions", ["status", "created_at"], unique=False
    )
    op.create_index(
        "ix_transactions_synthetic_label", "transactions", ["synthetic_label"], unique=False
    )
    op.create_index("ix_transactions_txn_reference", "transactions", ["txn_reference"], unique=True)

    op.create_table(
        "ledger_entries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("journal_batch_id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("ledger_account_id", sa.String(length=36), nullable=False),
        sa.Column("entry_type", sa.String(length=8), nullable=False),
        sa.Column("amount_paise", sa.BigInteger(), nullable=False),
        sa.Column("running_balance_paise", sa.BigInteger(), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("amount_paise > 0", name="ck_ledger_entries_amount_pos"),
        sa.CheckConstraint("entry_type IN ('DEBIT', 'CREDIT')", name="ck_ledger_entries_type"),
        sa.ForeignKeyConstraint(["ledger_account_id"], ["ledger_accounts.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ledger_entries_created_at", "ledger_entries", ["created_at"], unique=False)
    op.create_index(
        "ix_ledger_entries_journal_batch_id", "ledger_entries", ["journal_batch_id"], unique=False
    )
    op.create_index(
        "ix_ledger_entries_ledger_account_id",
        "ledger_entries",
        ["ledger_account_id"],
        unique=False,
    )
    op.create_index(
        "ix_ledger_entries_transaction_id", "ledger_entries", ["transaction_id"], unique=False
    )
    op.create_index(
        "ix_ledger_entries_txn_batch",
        "ledger_entries",
        ["transaction_id", "journal_batch_id"],
        unique=False,
    )

    op.create_table(
        "transaction_approvals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("approval_level", sa.Integer(), nullable=False),
        sa.Column("approver_user_id", sa.String(length=36), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=False),
        sa.Column("mfa_verified_at_action", sa.Boolean(), nullable=False),
        sa.Column("payload_hash_at_decision", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approver_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
        sa.UniqueConstraint(
            "transaction_id",
            "approval_level",
            "decision",
            "payload_hash_at_decision",
            name="uq_txn_approval_level_hash",
        ),
    )
    op.create_index(
        "ix_transaction_approvals_approver_user_id",
        "transaction_approvals",
        ["approver_user_id"],
        unique=False,
    )
    op.create_index(
        "ix_transaction_approvals_transaction_id",
        "transaction_approvals",
        ["transaction_id"],
        unique=False,
    )

    op.create_table(
        "transaction_holds",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("placed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("released_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["placed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["released_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_transaction_holds_transaction_id", "transaction_holds", ["transaction_id"], unique=False
    )

    op.create_table(
        "security_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("customer_id", sa.String(length=36), nullable=True),
        sa.Column("bank_account_id", sa.String(length=36), nullable=True),
        sa.Column("transaction_id", sa.String(length=36), nullable=True),
        sa.Column("device_id", sa.String(length=36), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("synthetic_label", sa.String(length=48), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_events_account_occurred",
        "security_events",
        ["bank_account_id", "occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_actor_user_id", "security_events", ["actor_user_id"], unique=False
    )
    op.create_index(
        "ix_security_events_bank_account_id",
        "security_events",
        ["bank_account_id"],
        unique=False,
    )
    op.create_index("ix_security_events_category", "security_events", ["category"], unique=False)
    op.create_index(
        "ix_security_events_correlation_id", "security_events", ["correlation_id"], unique=False
    )
    op.create_index(
        "ix_security_events_customer_id", "security_events", ["customer_id"], unique=False
    )
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"], unique=False)
    op.create_index(
        "ix_security_events_occurred_at", "security_events", ["occurred_at"], unique=False
    )
    op.create_index(
        "ix_security_events_sev_occurred",
        "security_events",
        ["severity", "occurred_at"],
        unique=False,
    )
    op.create_index("ix_security_events_severity", "security_events", ["severity"], unique=False)
    op.create_index(
        "ix_security_events_synthetic_label",
        "security_events",
        ["synthetic_label"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_transaction_id", "security_events", ["transaction_id"], unique=False
    )
    op.create_index(
        "ix_security_events_type_occurred",
        "security_events",
        ["event_type", "occurred_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("security_events")
    op.drop_table("transaction_holds")
    op.drop_table("transaction_approvals")
    op.drop_table("ledger_entries")
    op.drop_table("transactions")
    op.drop_table("beneficiaries")
    op.drop_table("ledger_accounts")
    op.drop_table("bank_accounts")
    op.drop_table("employees")
    op.drop_table("devices")
    op.drop_table("customer_profiles")
    op.drop_table("customers")
