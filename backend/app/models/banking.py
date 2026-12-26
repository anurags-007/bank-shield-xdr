"""Phase 2 Virtual Banking, Double-Entry Ledger, and Maker-Checker SQLAlchemy models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class Customer(Base):
    __tablename__ = "customers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    customer_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    phone_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    pan_masked: Mapped[str] = mapped_column(String(16), nullable=False)
    kyc_status: Mapped[str] = mapped_column(String(24), default="VERIFIED", nullable=False)
    kyc_risk_tier: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    segment: Mapped[str] = mapped_column(String(24), default="RETAIL", nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )

    profile: Mapped["CustomerProfile | None"] = relationship(
        back_populates="customer", uselist=False, cascade="all, delete-orphan"
    )
    accounts: Mapped[list["BankAccount"]] = relationship(
        back_populates="customer", cascade="all, delete-orphan"
    )


class CustomerProfile(Base):
    __tablename__ = "customer_profiles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    customer_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("customers.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    city: Mapped[str] = mapped_column(String(80), nullable=False)
    state: Mapped[str] = mapped_column(String(80), nullable=False)
    occupation: Mapped[str] = mapped_column(String(100), nullable=False)
    monthly_income_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    declared_source_of_funds: Mapped[str] = mapped_column(
        String(120), default="SALARY", nullable=False
    )
    is_pep_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )

    customer: Mapped[Customer] = relationship(back_populates="profile")


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    customer_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_fingerprint: Mapped[str] = mapped_column(
        String(128), unique=True, index=True, nullable=False
    )
    device_name: Mapped[str] = mapped_column(String(120), nullable=False)
    os_family: Mapped[str] = mapped_column(String(48), nullable=False)
    app_version: Mapped[str] = mapped_column(String(32), default="1.0.0-sim", nullable=False)
    trust_score: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_ip: Mapped[str] = mapped_column(String(64), default="10.200.0.1", nullable=False)
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class Employee(Base):
    __tablename__ = "employees"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    employee_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    department: Mapped[str] = mapped_column(String(80), nullable=False)
    role_title: Mapped[str] = mapped_column(String(80), nullable=False)
    branch_code: Mapped[str] = mapped_column(String(24), nullable=False)
    is_privileged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BankAccount(Base):
    __tablename__ = "bank_accounts"
    __table_args__ = (
        CheckConstraint(
            "balance_paise >= 0 OR allow_overdraft = 1 OR allow_overdraft = true",
            name="ck_bank_accounts_nonneg_balance",
        ),
        CheckConstraint("daily_limit_paise > 0", name="ck_bank_accounts_daily_limit_pos"),
        CheckConstraint("single_txn_limit_paise > 0", name="ck_bank_accounts_single_limit_pos"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    customer_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    account_number: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    ifsc_code: Mapped[str] = mapped_column(String(16), default="SIMB0000001", nullable=False)
    account_type: Mapped[str] = mapped_column(String(24), default="SAVINGS", nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="INR", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False, index=True)
    balance_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    allow_overdraft: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    daily_limit_paise: Mapped[int] = mapped_column(BigInteger, default=50_000_000, nullable=False)
    single_txn_limit_paise: Mapped[int] = mapped_column(
        BigInteger, default=25_000_000, nullable=False
    )
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )

    customer: Mapped[Customer] = relationship(back_populates="accounts")


class LedgerAccount(Base):
    __tablename__ = "ledger_accounts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    bank_account_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="CASCADE"), unique=True, nullable=True
    )
    ledger_code: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    account_name: Mapped[str] = mapped_column(String(150), nullable=False)
    normal_balance: Mapped[str] = mapped_column(String(16), default="CREDIT", nullable=False)
    balance_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class Beneficiary(Base):
    __tablename__ = "beneficiaries"
    __table_args__ = (
        UniqueConstraint("customer_id", "account_number", name="uq_beneficiaries_customer_account"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    customer_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    beneficiary_name: Mapped[str] = mapped_column(String(150), nullable=False)
    account_number: Mapped[str] = mapped_column(String(32), nullable=False)
    ifsc_code: Mapped[str] = mapped_column(String(16), default="SIMB0000001", nullable=False)
    upi_vpa: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="PENDING_COOLING", nullable=False)
    cooling_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class Transaction(Base):
    __tablename__ = "transactions"
    __table_args__ = (
        CheckConstraint("amount_paise > 0", name="ck_transactions_amount_pos"),
        CheckConstraint(
            "source_account_id <> destination_account_id", name="ck_transactions_distinct_accounts"
        ),
        Index("ix_transactions_status_created", "status", "created_at"),
        Index("ix_transactions_channel_created", "channel", "created_at"),
        Index("ix_transactions_src_created_at", "source_account_id", "created_at"),
        Index("ix_transactions_dst_created_at", "destination_account_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    txn_reference: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), unique=True, index=True, nullable=True
    )
    source_account_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    destination_account_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    beneficiary_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("beneficiaries.id", ondelete="SET NULL"), nullable=True
    )
    device_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    channel: Mapped[str] = mapped_column(String(24), nullable=False)
    amount_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="INR", nullable=False)
    purpose: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="CREATED", nullable=False, index=True)
    requires_dual_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    required_approval_levels: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    current_approval_level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reversed_by_txn_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    is_reversal: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    synthetic_label: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    __table_args__ = (
        CheckConstraint("amount_paise > 0", name="ck_ledger_entries_amount_pos"),
        CheckConstraint("entry_type IN ('DEBIT', 'CREDIT')", name="ck_ledger_entries_type"),
        Index("ix_ledger_entries_txn_batch", "transaction_id", "journal_batch_id"),
        Index("ix_ledger_entries_acct_created", "ledger_account_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    journal_batch_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    ledger_account_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("ledger_accounts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    entry_type: Mapped[str] = mapped_column(String(8), nullable=False)
    amount_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    running_balance_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class TransactionApproval(Base):
    __tablename__ = "transaction_approvals"
    __table_args__ = (
        UniqueConstraint(
            "transaction_id",
            "approval_level",
            "decision",
            "payload_hash_at_decision",
            name="uq_txn_approval_level_hash",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    approval_level: Mapped[int] = mapped_column(Integer, nullable=False)
    approver_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    mfa_verified_at_action: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    payload_hash_at_decision: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class TransactionHold(Base):
    __tablename__ = "transaction_holds"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    placed_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    released_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
