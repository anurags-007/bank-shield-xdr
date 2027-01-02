"""Strict Pydantic schemas for Phase 2 Banking, Ledger, Maker-Checker, and Events."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.auth.schemas import StrictSchema

MAX_PAISE = 10_000_000_000_000  # INR 1,000 Crore per transaction ceiling (int64 safe)


class CreateCustomerRequest(StrictSchema):
    full_name: str = Field(min_length=2, max_length=150)
    email: str = Field(min_length=5, max_length=255)
    phone_masked: str = Field(default="+91-98XX-XX0000", min_length=6, max_length=32)
    pan_masked: str = Field(default="SIMPK0000Z", min_length=5, max_length=16)
    segment: Literal["RETAIL", "CORPORATE"] = "RETAIL"
    kyc_status: Literal["PENDING", "VERIFIED", "REJECTED"] = "VERIFIED"
    kyc_risk_tier: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    city: str = Field(default="Mumbai", min_length=2, max_length=80)
    state: str = Field(default="Maharashtra", min_length=2, max_length=80)
    occupation: str = Field(default="Salaried Professional", min_length=2, max_length=100)
    monthly_income_paise: int = Field(default=10_000_000, ge=0)


class CustomerOut(BaseModel):
    id: str
    user_id: str | None
    customer_code: str
    full_name: str
    email: str
    phone_masked: str
    pan_masked: str
    kyc_status: str
    kyc_risk_tier: str
    segment: str
    is_synthetic: bool
    created_at: datetime


class RegisterDeviceRequest(StrictSchema):
    device_fingerprint: str = Field(min_length=6, max_length=128)
    device_name: str = Field(min_length=2, max_length=120)
    os_family: str = Field(min_length=2, max_length=48)


class DeviceOut(BaseModel):
    id: str
    customer_id: str
    device_fingerprint: str
    device_name: str
    os_family: str
    trust_score: int
    is_trusted: bool
    last_ip: str
    registered_at: datetime


class CreateAccountRequest(StrictSchema):
    customer_id: str
    account_type: Literal["SAVINGS", "CURRENT", "CORPORATE"] = "SAVINGS"
    initial_deposit_paise: int = Field(default=0, ge=0, le=5_000_000_000)
    daily_limit_paise: int = Field(default=50_000_000, gt=0, le=MAX_PAISE)
    single_txn_limit_paise: int = Field(default=25_000_000, gt=0, le=MAX_PAISE)


class UpdateAccountStatusRequest(StrictSchema):
    status: Literal["ACTIVE", "SUSPENDED", "FROZEN", "CLOSED"]
    reason: str = Field(min_length=3, max_length=200)


class FundAccountRequest(StrictSchema):
    amount_paise: int = Field(gt=0, le=5_000_000_000)
    purpose: str = Field(default="Synthetic treasury deposit", min_length=3, max_length=200)


class BankAccountOut(BaseModel):
    id: str
    customer_id: str
    account_number: str
    ifsc_code: str
    account_type: str
    currency: str
    status: str
    balance_paise: int
    allow_overdraft: bool
    daily_limit_paise: int
    single_txn_limit_paise: int
    is_synthetic: bool
    version: int
    created_at: datetime


class CreateBeneficiaryRequest(StrictSchema):
    customer_id: str
    beneficiary_name: str = Field(min_length=2, max_length=150)
    account_number: str = Field(min_length=6, max_length=32)
    ifsc_code: str = Field(default="SIMB0000001", min_length=6, max_length=16)
    upi_vpa: str | None = Field(default=None, max_length=120)
    cooling_minutes: int = Field(default=30, ge=0, le=1440)


class BeneficiaryOut(BaseModel):
    id: str
    customer_id: str
    beneficiary_name: str
    account_number: str
    ifsc_code: str
    upi_vpa: str | None
    status: str
    cooling_until: datetime
    is_synthetic: bool
    created_at: datetime


class CreateTransactionRequest(StrictSchema):
    source_account_id: str
    destination_account_id: str
    channel: Literal["INTERNAL", "UPI", "IMPS", "NEFT", "RTGS", "CORPORATE", "ATM"]
    amount_paise: int = Field(gt=0, le=MAX_PAISE)
    purpose: str = Field(min_length=3, max_length=255)
    idempotency_key: str | None = Field(default=None, min_length=6, max_length=128)
    beneficiary_id: str | None = None
    device_id: str | None = None


class ModifyTransactionRequest(StrictSchema):
    amount_paise: int | None = Field(default=None, gt=0, le=MAX_PAISE)
    purpose: str | None = Field(default=None, min_length=3, max_length=255)


class ApprovalDecisionRequest(StrictSchema):
    reason: str = Field(default="", max_length=255)
    expected_payload_hash: str | None = Field(default=None, min_length=64, max_length=64)
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)


class RiskReviewDecisionRequest(StrictSchema):
    decision: Literal["CLEAR_AND_EXECUTE", "HOLD"]
    reason: str = Field(default="", max_length=255)


class ReleaseHoldRequest(StrictSchema):
    action: Literal["RETURN_TO_RISK_REVIEW", "CANCEL"]
    reason: str = Field(min_length=3, max_length=255)


class ReverseTransactionRequest(StrictSchema):
    reason: str = Field(min_length=3, max_length=255)


class TransactionOut(BaseModel):
    id: str
    txn_reference: str
    idempotency_key: str | None
    source_account_id: str
    destination_account_id: str
    beneficiary_id: str | None
    device_id: str | None
    channel: str
    amount_paise: int
    currency: str
    purpose: str
    status: str
    requires_dual_approval: bool
    required_approval_levels: int
    current_approval_level: int
    payload_hash: str
    created_by_user_id: str | None
    submitted_at: datetime | None
    approval_expires_at: datetime | None
    executed_at: datetime | None
    reversed_by_txn_id: str | None
    is_reversal: bool
    failure_reason: str | None
    is_synthetic: bool
    synthetic_label: str | None
    created_at: datetime


class TransactionApprovalOut(BaseModel):
    id: str
    transaction_id: str
    approval_level: int
    approver_user_id: str
    decision: str
    mfa_verified_at_action: bool
    payload_hash_at_decision: str
    reason: str
    created_at: datetime


class LedgerEntryOut(BaseModel):
    id: str
    journal_batch_id: str
    transaction_id: str
    ledger_account_id: str
    entry_type: str
    amount_paise: int
    running_balance_paise: int
    description: str
    created_at: datetime


class SecurityEventOut(BaseModel):
    id: str
    schema_version: str
    event_type: str
    category: str
    severity: str
    actor_user_id: str | None
    customer_id: str | None
    bank_account_id: str | None
    transaction_id: str | None
    device_id: str | None = None
    ip_address: str
    destination_ip: str | None = None
    employee_id: str | None = None
    session_id: str | None = None
    hostname: str | None = None
    process_name: str | None = None
    rule_id: str | None = None
    correlation_id: str
    summary: str
    metadata: dict[str, Any]
    source_type: str = "banking_app"
    source_name: str = "bankshield-core"
    event_action: str | None = None
    event_outcome: str | None = None
    ingestion_timestamp: datetime | None = None
    raw_event_reference: str | None = None
    is_synthetic: bool
    synthetic_label: str | None
    occurred_at: datetime


class GenerateDatasetRequest(StrictSchema):
    profile: Literal["micro", "small", "standard"] = "small"
    seed: int = Field(default=20261225, ge=1, le=2_147_483_647)
