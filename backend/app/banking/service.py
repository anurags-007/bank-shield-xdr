"""Virtual Banking & Maker-Checker state machine service."""

import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.rbac import AuthenticatedPrincipal
from app.core.security import utc_now, verify_and_consume_totp_step
from app.fraud.risk_engine import score_transaction_realtime
from app.ledger.service import (
    LedgerError,
    compute_treasury_funding_txn,
    compute_txn_payload_hash,
    default_approval_expiry,
    execute_double_entry_transfer,
)
from app.models.banking import (
    BankAccount,
    Beneficiary,
    Customer,
    CustomerProfile,
    Device,
    LedgerAccount,
    Transaction,
    TransactionApproval,
    TransactionHold,
)
from app.models.fraud import FraudReview, RiskScore

# High-value dual-approval threshold: INR 2,00,000.00 = 20,000,000 paise
HIGH_VALUE_DUAL_APPROVAL_PAISE = 20_000_000
HIGH_VALUE_RISK_THRESHOLD_PAISE = 10_000_000

VALID_CHANNELS = frozenset({"INTERNAL", "UPI", "IMPS", "NEFT", "RTGS", "CORPORATE", "ATM"})


class BankingError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "BANKING_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def assert_customer_access(
    db: Session,
    principal: AuthenticatedPrincipal,
    customer_id: str,
    *,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system",
) -> Customer:
    """Enforce object-level authorization (anti-BOLA/IDOR) for customer records."""
    cust = db.get(Customer, customer_id)
    if cust is None:
        raise BankingError("Customer not found.", 404, "NOT_FOUND")

    is_customer_only = set(principal.roles) == {"simulated_customer"}
    if is_customer_only and cust.user_id != principal.user.id:
        emit_security_event(
            db,
            event_type="UNAUTHORIZED_ACCOUNT_ACCESS",
            category="ACCOUNT",
            severity="HIGH",
            summary=f"BOLA attempt by {principal.user.email} on customer {cust.customer_code}",
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            customer_id=cust.id,
            ip_address=ip_address,
        )
        record_audit_log(
            db,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            action="BOLA_ACCESS_DENIED",
            resource_type="customer",
            resource_id=cust.id,
            outcome="BLOCKED",
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
        db.commit()
        raise BankingError("Access denied to target customer record.", 403, "BOLA_FORBIDDEN")
    return cust


def assert_account_access(
    db: Session,
    principal: AuthenticatedPrincipal,
    account_id: str,
    *,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system",
) -> BankAccount:
    """Enforce object-level authorization (anti-BOLA/IDOR) for bank accounts."""
    acct = db.get(BankAccount, account_id)
    if acct is None:
        raise BankingError("Bank account not found.", 404, "NOT_FOUND")

    is_customer_only = set(principal.roles) == {"simulated_customer"}
    if is_customer_only:
        cust = db.get(Customer, acct.customer_id)
        if cust is None or cust.user_id != principal.user.id:
            emit_security_event(
                db,
                event_type="UNAUTHORIZED_ACCOUNT_ACCESS",
                category="ACCOUNT",
                severity="HIGH",
                summary=f"BOLA attempt by {principal.user.email} on account {acct.account_number}",
                correlation_id=correlation_id,
                actor_user_id=principal.user.id,
                bank_account_id=acct.id,
                ip_address=ip_address,
            )
            record_audit_log(
                db,
                actor_user_id=principal.user.id,
                actor_email=principal.user.email,
                action="BOLA_ACCOUNT_DENIED",
                resource_type="bank_account",
                resource_id=acct.id,
                outcome="BLOCKED",
                ip_address=ip_address,
                correlation_id=correlation_id,
            )
            db.commit()
            raise BankingError("Access denied to target bank account.", 403, "BOLA_FORBIDDEN")
    return acct


def create_customer(
    db: Session,
    *,
    full_name: str,
    email: str,
    phone_masked: str,
    pan_masked: str,
    segment: str,
    kyc_status: str,
    kyc_risk_tier: str,
    city: str,
    state: str,
    occupation: str,
    monthly_income_paise: int,
    actor_user_id: str,
    actor_email: str,
    ip_address: str,
    correlation_id: str,
) -> Customer:
    email_norm = email.strip().lower()
    if db.execute(select(Customer).where(Customer.email == email_norm)).scalar_one_or_none():
        raise BankingError("Customer email already exists.", 409, "DUPLICATE_EMAIL")

    cust = Customer(
        customer_code=f"SYN-CUST-{uuid.uuid4().hex[:8].upper()}",
        full_name=full_name.strip(),
        email=email_norm,
        phone_masked=phone_masked.strip(),
        pan_masked=pan_masked.strip().upper(),
        kyc_status=kyc_status,
        kyc_risk_tier=kyc_risk_tier,
        segment=segment,
        is_synthetic=True,
    )
    db.add(cust)
    db.flush()
    db.add(
        CustomerProfile(
            customer_id=cust.id,
            city=city.strip(),
            state=state.strip(),
            occupation=occupation.strip(),
            monthly_income_paise=monthly_income_paise,
        )
    )
    emit_security_event(
        db,
        event_type="CUSTOMER_CREATED",
        category="BANKING",
        severity="INFO",
        summary=f"Created synthetic customer {cust.customer_code} ({cust.segment})",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=cust.id,
        ip_address=ip_address,
        metadata={"customer_code": cust.customer_code, "kyc_status": kyc_status},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="CUSTOMER_CREATED",
        resource_type="customer",
        resource_id=cust.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(cust)
    return cust


def create_bank_account(
    db: Session,
    *,
    customer_id: str,
    account_type: str,
    initial_deposit_paise: int,
    daily_limit_paise: int,
    single_txn_limit_paise: int,
    actor_user_id: str,
    actor_email: str,
    ip_address: str,
    correlation_id: str,
) -> BankAccount:
    cust = db.get(Customer, customer_id)
    if cust is None:
        raise BankingError("Customer not found.", 404)

    acct_num = f"SIM99{uuid.uuid4().int % 10**10:010d}"
    acct = BankAccount(
        customer_id=cust.id,
        account_number=acct_num,
        ifsc_code="SIMB0000001",
        account_type=account_type,
        status="ACTIVE",
        balance_paise=0,
        allow_overdraft=False,
        daily_limit_paise=daily_limit_paise,
        single_txn_limit_paise=single_txn_limit_paise,
        is_synthetic=True,
    )
    db.add(acct)
    db.flush()
    db.add(
        LedgerAccount(
            bank_account_id=acct.id,
            ledger_code=f"LIAB-{acct_num}",
            account_name=f"{cust.full_name} ({account_type})",
            normal_balance="CREDIT",
            balance_paise=0,
        )
    )
    db.flush()

    emit_security_event(
        db,
        event_type="ACCOUNT_CREATED",
        category="ACCOUNT",
        severity="INFO",
        summary=f"Created synthetic {account_type} account {acct.account_number}",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=cust.id,
        bank_account_id=acct.id,
        ip_address=ip_address,
        metadata={"account_number": acct.account_number, "account_type": account_type},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="ACCOUNT_CREATED",
        resource_type="bank_account",
        resource_id=acct.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"account_number": acct.account_number},
    )

    if initial_deposit_paise > 0:
        compute_treasury_funding_txn(
            db,
            destination_account=acct,
            amount_paise=initial_deposit_paise,
            purpose="Initial synthetic account funding",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            ip_address=ip_address,
            correlation_id=correlation_id,
        )

    db.commit()
    db.refresh(acct)
    return acct


def update_account_status(
    db: Session,
    *,
    account: BankAccount,
    new_status: str,
    reason: str,
    actor_user_id: str,
    actor_email: str,
    ip_address: str,
    correlation_id: str,
) -> BankAccount:
    if account.account_type == "INTERNAL_SYSTEM":
        raise BankingError("Cannot suspend internal system treasury account.", 400)
    old_status = account.status
    account.status = new_status
    event_type = (
        "ACCOUNT_SUSPENDED" if new_status in {"SUSPENDED", "FROZEN"} else "ACCOUNT_STATUS_CHANGED"
    )
    sev = "HIGH" if new_status in {"SUSPENDED", "FROZEN"} else "INFO"

    emit_security_event(
        db,
        event_type=event_type,
        category="ACCOUNT",
        severity=sev,
        summary=f"Account {account.account_number} status {old_status} -> {new_status}: {reason}",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=account.customer_id,
        bank_account_id=account.id,
        ip_address=ip_address,
        metadata={"old_status": old_status, "new_status": new_status, "reason": reason},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="ACCOUNT_STATUS_UPDATED",
        resource_type="bank_account",
        resource_id=account.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"old_status": old_status, "new_status": new_status, "reason": reason},
    )
    db.commit()
    db.refresh(account)
    return account


def register_device(
    db: Session,
    *,
    customer_id: str,
    device_fingerprint: str,
    device_name: str,
    os_family: str,
    ip_address: str,
    actor_user_id: str,
    correlation_id: str,
) -> Device:
    existing = db.execute(
        select(Device).where(Device.device_fingerprint == device_fingerprint)
    ).scalar_one_or_none()
    if existing is not None:
        raise BankingError("Device fingerprint already registered.", 409)

    dev = Device(
        customer_id=customer_id,
        device_fingerprint=device_fingerprint,
        device_name=device_name,
        os_family=os_family,
        trust_score=65,
        is_trusted=False,
        last_ip=ip_address,
    )
    db.add(dev)
    db.flush()
    emit_security_event(
        db,
        event_type="DEVICE_REGISTERED",
        category="DEVICE",
        severity="LOW",
        summary=f"New device {device_name} ({os_family}) registered for customer",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=customer_id,
        device_id=dev.id,
        ip_address=ip_address,
        metadata={"os_family": os_family, "trust_score": dev.trust_score},
    )
    db.commit()
    db.refresh(dev)
    return dev


def create_beneficiary(
    db: Session,
    *,
    customer_id: str,
    beneficiary_name: str,
    account_number: str,
    ifsc_code: str,
    upi_vpa: str | None,
    cooling_minutes: int,
    actor_user_id: str,
    actor_email: str,
    ip_address: str,
    correlation_id: str,
) -> Beneficiary:
    if not account_number.startswith("SIM"):
        raise BankingError(
            "Synthetic-only guard: beneficiary account numbers must begin with 'SIM'.", 400
        )
    dup = db.execute(
        select(Beneficiary).where(
            Beneficiary.customer_id == customer_id,
            Beneficiary.account_number == account_number,
        )
    ).scalar_one_or_none()
    if dup is not None:
        raise BankingError("Beneficiary already registered for this customer.", 409)

    ben = Beneficiary(
        customer_id=customer_id,
        beneficiary_name=beneficiary_name.strip(),
        account_number=account_number.strip(),
        ifsc_code=ifsc_code.strip().upper(),
        upi_vpa=upi_vpa.strip().lower() if upi_vpa else None,
        status="PENDING_COOLING",
        cooling_until=utc_now() + timedelta(minutes=cooling_minutes),
        is_synthetic=True,
    )
    db.add(ben)
    db.flush()
    emit_security_event(
        db,
        event_type="BENEFICIARY_ADDED",
        category="BANKING",
        severity="LOW",
        summary=f"Beneficiary {ben.account_number} added (cooling {cooling_minutes}m)",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=customer_id,
        ip_address=ip_address,
        metadata={"beneficiary_id": ben.id, "cooling_minutes": cooling_minutes},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="BENEFICIARY_CREATED",
        resource_type="beneficiary",
        resource_id=ben.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(ben)
    return ben


def approve_beneficiary(
    db: Session,
    *,
    beneficiary: Beneficiary,
    actor_user_id: str,
    actor_email: str,
    ip_address: str,
    correlation_id: str,
) -> Beneficiary:
    beneficiary.status = "ACTIVE"
    beneficiary.approved_by_user_id = actor_user_id
    beneficiary.cooling_until = utc_now()
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="BENEFICIARY_APPROVED",
        resource_type="beneficiary",
        resource_id=beneficiary.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(beneficiary)
    return beneficiary


def create_transaction_draft(
    db: Session,
    *,
    principal: AuthenticatedPrincipal,
    source_account_id: str,
    destination_account_id: str,
    channel: str,
    amount_paise: int,
    purpose: str,
    idempotency_key: str,
    beneficiary_id: str | None,
    device_id: str | None,
    ip_address: str,
    correlation_id: str,
) -> tuple[Transaction, bool]:
    """Create a transaction in CREATED state with strict idempotency protection."""
    existing = db.execute(
        select(Transaction).where(Transaction.idempotency_key == idempotency_key)
    ).scalar_one_or_none()
    if existing is not None:
        if existing.created_by_user_id != principal.user.id:
            emit_security_event(
                db,
                event_type="CROSS_USER_IDEMPOTENCY_CONFLICT",
                category="BANKING",
                severity="HIGH",
                summary=f"Blocked cross-actor idempotency replay for key {idempotency_key[:64]}",
                correlation_id=correlation_id,
                actor_user_id=principal.user.id,
                ip_address=ip_address,
                metadata={"idempotency_key": idempotency_key[:64]},
            )
            db.commit()
            raise BankingError(
                "Idempotency key belongs to another actor.",
                409,
                "IDEMPOTENCY_KEY_CONFLICT",
            )
        assert_account_access(
            db,
            principal,
            existing.source_account_id,
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
        emit_security_event(
            db,
            event_type="DUPLICATE_TRANSACTION_REQUEST",
            category="BANKING",
            severity="LOW",
            summary=f"Idempotent replay detected for key {idempotency_key}",
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=existing.id,
            ip_address=ip_address,
            metadata={"idempotency_key": idempotency_key},
        )
        db.commit()
        return existing, True

    if channel not in VALID_CHANNELS:
        raise BankingError(f"Unsupported channel '{channel}'.", 400)
    if source_account_id == destination_account_id:
        raise BankingError("Source and destination accounts must be distinct.", 400)
    if amount_paise <= 0:
        raise BankingError("Transaction amount must be strictly positive.", 400)

    src = assert_account_access(
        db, principal, source_account_id, ip_address=ip_address, correlation_id=correlation_id
    )
    dst = db.get(BankAccount, destination_account_id)
    if dst is None:
        raise BankingError("Destination bank account not found.", 404)

    requires_dual = amount_paise >= HIGH_VALUE_DUAL_APPROVAL_PAISE or channel == "CORPORATE"
    req_levels = 2 if requires_dual else 1

    txn = Transaction(
        txn_reference=f"SIMTXN-{uuid.uuid4().hex[:12].upper()}",
        idempotency_key=idempotency_key,
        source_account_id=src.id,
        destination_account_id=dst.id,
        beneficiary_id=beneficiary_id,
        device_id=device_id,
        channel=channel,
        amount_paise=amount_paise,
        currency="INR",
        purpose=purpose.strip(),
        status="CREATED",
        requires_dual_approval=requires_dual,
        required_approval_levels=req_levels,
        current_approval_level=0,
        payload_hash=compute_txn_payload_hash(
            source_account_id=src.id,
            destination_account_id=dst.id,
            channel=channel,
            amount_paise=amount_paise,
            purpose=purpose.strip(),
        ),
        created_by_user_id=principal.user.id,
        is_synthetic=True,
    )
    db.add(txn)
    db.flush()

    emit_security_event(
        db,
        event_type="TRANSACTION_CREATED",
        category="BANKING",
        severity="INFO",
        summary=f"Created {channel} draft {txn.txn_reference} ({amount_paise} paise)",
        correlation_id=correlation_id,
        actor_user_id=principal.user.id,
        customer_id=src.customer_id,
        bank_account_id=src.id,
        transaction_id=txn.id,
        device_id=device_id,
        ip_address=ip_address,
        metadata={"requires_dual_approval": requires_dual, "amount_paise": amount_paise},
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="TXN_CREATED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"txn_reference": txn.txn_reference, "amount_paise": amount_paise},
    )
    db.commit()
    db.refresh(txn)
    return txn, False


def modify_transaction_amount_or_purpose(
    db: Session,
    *,
    txn: Transaction,
    amount_paise: int | None,
    purpose: str | None,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> Transaction:
    """Modify transaction details; invalidates prior approvals if submitted/approved."""
    if txn.status in {"EXECUTED", "REJECTED", "CANCELLED", "EXPIRED", "FAILED"}:
        raise BankingError(f"Cannot modify terminal transaction in state {txn.status}.", 409)

    if txn.created_by_user_id != principal.user.id and "super_admin" not in principal.roles:
        raise BankingError("Only the transaction creator can modify transaction details.", 403)

    prior_status = txn.status
    if amount_paise is not None:
        if amount_paise <= 0:
            raise BankingError("Amount must be positive.", 400)
        txn.amount_paise = amount_paise
        txn.requires_dual_approval = (
            amount_paise >= HIGH_VALUE_DUAL_APPROVAL_PAISE or txn.channel == "CORPORATE"
        )
        txn.required_approval_levels = 2 if txn.requires_dual_approval else 1
    if purpose is not None:
        txn.purpose = purpose.strip()

    txn.payload_hash = compute_txn_payload_hash(
        source_account_id=txn.source_account_id,
        destination_account_id=txn.destination_account_id,
        channel=txn.channel,
        amount_paise=txn.amount_paise,
        purpose=txn.purpose,
    )

    # Invalidate prior approvals & stale risk scores if it had already left CREATED
    if prior_status != "CREATED":
        txn.status = "CREATED"
        txn.current_approval_level = 0
        txn.submitted_at = None
        txn.approval_expires_at = None
        for rs in db.execute(select(RiskScore).where(RiskScore.transaction_id == txn.id)).scalars():
            rs.is_stale = True
        emit_security_event(
            db,
            event_type="TRANSACTION_MODIFIED_APPROVAL_INVALIDATED",
            category="APPROVAL",
            severity="HIGH",
            summary=(
                f"Transaction {txn.txn_reference} modified after {prior_status}; "
                "approvals invalidated"
            ),
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
            metadata={"prior_status": prior_status},
        )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="TXN_MODIFIED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"prior_status": prior_status, "new_payload_hash": txn.payload_hash},
    )
    db.commit()
    db.refresh(txn)
    return txn


def submit_transaction(
    db: Session,
    *,
    txn: Transaction,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> Transaction:
    if txn.status != "CREATED":
        raise BankingError(
            f"Only CREATED transactions can be submitted (current: {txn.status}).", 409
        )
    if txn.created_by_user_id != principal.user.id and "banking_maker" not in principal.roles:
        raise BankingError("Unauthorized submission.", 403)

    now = utc_now()
    txn.status = "PENDING_APPROVAL"
    txn.submitted_at = now
    txn.approval_expires_at = default_approval_expiry()
    txn.current_approval_level = 0

    emit_security_event(
        db,
        event_type="TRANSACTION_SUBMITTED",
        category="APPROVAL",
        severity="INFO",
        summary=f"Transaction {txn.txn_reference} submitted for maker-checker approval",
        correlation_id=correlation_id,
        actor_user_id=principal.user.id,
        transaction_id=txn.id,
        ip_address=ip_address,
        metadata={"required_levels": txn.required_approval_levels},
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="TXN_SUBMITTED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(txn)
    return txn


def _check_mfa_step_up(
    db: Session, principal: AuthenticatedPrincipal, totp_code: str | None
) -> bool:
    if totp_code:
        if not principal.user.mfa_enabled or not principal.user.mfa_secret:
            return False
        from app.core.kms import KmsError
        from app.core.mfa_crypto import decrypt_mfa_secret

        try:
            secret = decrypt_mfa_secret(
                db,
                user_id=principal.user.id,
                stored_value=principal.user.mfa_secret,
                actor_user_id=principal.user.id,
                actor_email=principal.user.email,
            )
        except KmsError:
            return False
        return verify_and_consume_totp_step(
            db,
            user_id=principal.user.id,
            secret=secret,
            code=totp_code,
            purpose="TXN_APPROVAL_STEPUP",
        )
    return bool(principal.mfa_verified)


def approve_or_reject_transaction(
    db: Session,
    *,
    txn: Transaction,
    decision: str,
    reason: str,
    expected_payload_hash: str | None,
    approval_idempotency_key: str | None,
    totp_code: str | None,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> Transaction:
    """Enforce Maker-Checker rules, MFA step-up, expiry, and replay protection."""
    if decision not in {"APPROVED", "REJECTED"}:
        raise BankingError("Decision must be APPROVED or REJECTED.", 400)

    # 1. Replay check via idempotency key
    if approval_idempotency_key:
        replayed = db.execute(
            select(TransactionApproval).where(
                TransactionApproval.idempotency_key == approval_idempotency_key
            )
        ).scalar_one_or_none()
        if replayed is not None:
            emit_security_event(
                db,
                event_type="APPROVAL_REPLAY_BLOCKED",
                category="APPROVAL",
                severity="HIGH",
                summary=f"Blocked approval replay on {txn.txn_reference}",
                correlation_id=correlation_id,
                actor_user_id=principal.user.id,
                transaction_id=txn.id,
                ip_address=ip_address,
            )
            db.commit()
            raise BankingError(
                "Approval replay detected; request rejected.", 409, "APPROVAL_REPLAY"
            )

    # 2. State validation
    if txn.status != "PENDING_APPROVAL":
        raise BankingError(
            f"Transaction is not awaiting approval (current state: {txn.status}).",
            409,
            "INVALID_STATE_TRANSITION",
        )

    # 3. Expiration check
    now = utc_now()
    if txn.approval_expires_at and txn.approval_expires_at.replace(tzinfo=now.tzinfo) <= now:
        txn.status = "EXPIRED"
        emit_security_event(
            db,
            event_type="TRANSACTION_APPROVAL_EXPIRED",
            category="APPROVAL",
            severity="MEDIUM",
            summary=f"Approval window expired for {txn.txn_reference}",
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
        )
        db.commit()
        raise BankingError("Transaction approval window has expired.", 409, "APPROVAL_EXPIRED")

    # 4. Maker self-approval block (backend-enforced!)
    if txn.created_by_user_id == principal.user.id:
        emit_security_event(
            db,
            event_type="UNAUTHORIZED_APPROVAL_ATTEMPT",
            category="APPROVAL",
            severity="HIGH",
            summary=(
                f"Maker self-approval blocked for {principal.user.email} on {txn.txn_reference}"
            ),
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
            synthetic_label="APPROVAL_ABUSE",
        )
        record_audit_log(
            db,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            action="MAKER_SELF_APPROVAL_BLOCKED",
            resource_type="transaction",
            resource_id=txn.id,
            outcome="BLOCKED",
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
        db.commit()
        raise BankingError(
            "Separation of duties violation: Maker cannot approve their own transaction.",
            403,
            "SELF_APPROVAL_FORBIDDEN",
        )

    # 5. Payload integrity check (prevents TOCTOU / post-submission modification race)
    if expected_payload_hash and expected_payload_hash != txn.payload_hash:
        raise BankingError(
            "Transaction payload changed after submission; stale approval rejected.",
            409,
            "PAYLOAD_HASH_MISMATCH",
        )

    # 6. MFA step-up required for high-value / dual-approval transactions
    mfa_ok = _check_mfa_step_up(db, principal, totp_code)
    if txn.requires_dual_approval and not mfa_ok:
        emit_security_event(
            db,
            event_type="APPROVAL_MFA_REQUIRED",
            category="APPROVAL",
            severity="MEDIUM",
            summary=f"High-value approval blocked without MFA step-up on {txn.txn_reference}",
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
        )
        db.commit()
        raise BankingError(
            "MFA step-up verification required for high-value transaction approval.",
            403,
            "MFA_STEP_UP_REQUIRED",
        )

    if decision == "REJECTED":
        next_level = txn.current_approval_level + 1
        db.add(
            TransactionApproval(
                transaction_id=txn.id,
                approval_level=next_level,
                approver_user_id=principal.user.id,
                decision="REJECTED",
                mfa_verified_at_action=mfa_ok,
                payload_hash_at_decision=txn.payload_hash,
                idempotency_key=approval_idempotency_key,
                reason=reason,
            )
        )
        txn.status = "REJECTED"
        txn.failure_reason = reason[:200] or "REJECTED_BY_CHECKER"
        emit_security_event(
            db,
            event_type="TRANSACTION_REJECTED",
            category="APPROVAL",
            severity="MEDIUM",
            summary=f"Checker {principal.user.email} rejected {txn.txn_reference}: {reason}",
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
        )
        record_audit_log(
            db,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            action="TXN_REJECTED",
            resource_type="transaction",
            resource_id=txn.id,
            outcome="SUCCESS",
            ip_address=ip_address,
            correlation_id=correlation_id,
            details={"reason": reason},
        )
        db.commit()
        db.refresh(txn)
        return txn

    # Check if same checker already approved an earlier level
    prior_same_checker = db.execute(
        select(TransactionApproval).where(
            TransactionApproval.transaction_id == txn.id,
            TransactionApproval.approver_user_id == principal.user.id,
            TransactionApproval.decision == "APPROVED",
            TransactionApproval.payload_hash_at_decision == txn.payload_hash,
        )
    ).scalar_one_or_none()
    if prior_same_checker is not None:
        raise BankingError(
            "Dual approval requires two distinct authorized checkers.",
            403,
            "DUPLICATE_CHECKER_FORBIDDEN",
        )

    next_level = txn.current_approval_level + 1
    db.add(
        TransactionApproval(
            transaction_id=txn.id,
            approval_level=next_level,
            approver_user_id=principal.user.id,
            decision="APPROVED",
            mfa_verified_at_action=mfa_ok,
            payload_hash_at_decision=txn.payload_hash,
            idempotency_key=approval_idempotency_key,
            reason=reason,
        )
    )
    txn.current_approval_level = next_level

    emit_security_event(
        db,
        event_type="TRANSACTION_APPROVED",
        category="APPROVAL",
        severity="INFO",
        summary=(
            f"Approval level {next_level}/{txn.required_approval_levels} granted on "
            f"{txn.txn_reference} by {principal.user.email}"
        ),
        correlation_id=correlation_id,
        actor_user_id=principal.user.id,
        transaction_id=txn.id,
        ip_address=ip_address,
        metadata={"level": next_level, "required": txn.required_approval_levels},
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="TXN_APPROVED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"level": next_level, "required_levels": txn.required_approval_levels},
    )

    # Once all approval levels are satisfied -> APPROVED -> RISK_REVIEW -> real-time fraud scoring!
    if next_level >= txn.required_approval_levels:
        txn.status = "RISK_REVIEW"
        emit_security_event(
            db,
            event_type="TRANSACTION_ENTERED_RISK_REVIEW",
            category="BANKING",
            severity="INFO",
            summary=(
                f"{txn.txn_reference} passed maker-checker and entered real-time Fraud RISK_REVIEW"
            ),
            correlation_id=correlation_id,
            actor_user_id=principal.user.id,
            transaction_id=txn.id,
            ip_address=ip_address,
        )
        db.flush()
        score_transaction_realtime(
            db,
            txn=txn,
            actor_user_id=principal.user.id,
            ip_address=ip_address,
            correlation_id=correlation_id,
        )

    db.commit()
    db.refresh(txn)
    return txn


def evaluate_and_resolve_risk_review(
    db: Session,
    *,
    txn: Transaction,
    decision: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> Transaction:
    """Phase 4 Fraud Risk Review Gate bound to payload_hash and active RiskScore."""
    if txn.status != "RISK_REVIEW":
        raise BankingError(
            f"Transaction must be in RISK_REVIEW state (current: {txn.status}).",
            409,
            "INVALID_STATE_TRANSITION",
        )
    if txn.created_by_user_id == principal.user.id:
        raise BankingError("Maker cannot clear risk review on their own transaction.", 403)

    if decision not in {"CLEAR_AND_EXECUTE", "HOLD"}:
        raise BankingError("Risk review decision must be CLEAR_AND_EXECUTE or HOLD.", 400)

    # Ensure a fresh, payload-bound risk assessment exists before clearing
    now = utc_now()
    active_rs = db.execute(
        select(RiskScore)
        .where(
            RiskScore.transaction_id == txn.id,
            RiskScore.payload_hash_bound == txn.payload_hash,
            RiskScore.is_stale.is_(False),
            RiskScore.expires_at > now,
        )
        .order_by(RiskScore.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if active_rs is None and decision == "CLEAR_AND_EXECUTE":
        res = score_transaction_realtime(
            db,
            txn=txn,
            actor_user_id=principal.user.id,
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
        active_rs = res["risk_score"]
        db.refresh(txn)
        if txn.status != "RISK_REVIEW":
            return txn

    # If a CRITICAL hold or pending FraudReview exists, resolve it alongside clearance
    pending_revs = (
        db.execute(
            select(FraudReview).where(
                FraudReview.transaction_id == txn.id, FraudReview.status == "PENDING"
            )
        )
        .scalars()
        .all()
    )
    for rev in pending_revs:
        rev.status = "APPROVED" if decision == "CLEAR_AND_EXECUTE" else "REJECTED"
        rev.decision_by_user_id = principal.user.id
        rev.decision_reason = reason[:255] or decision
        rev.decided_at = now

    # Check cooling period on beneficiary if attached
    if decision == "CLEAR_AND_EXECUTE" and txn.beneficiary_id:
        ben = db.get(Beneficiary, txn.beneficiary_id)
        now = utc_now()
        if ben and (ben.status != "ACTIVE" or ben.cooling_until.replace(tzinfo=now.tzinfo) > now):
            txn.status = "ON_HOLD"
            db.add(
                TransactionHold(
                    transaction_id=txn.id,
                    reason="DEV_RISK_GATE: Beneficiary is still in cooling period or inactive.",
                    placed_by_user_id=principal.user.id,
                )
            )
            emit_security_event(
                db,
                event_type="TRANSACTION_HELD_COOLING_BENEFICIARY",
                category="BANKING",
                severity="HIGH",
                summary=f"Held {txn.txn_reference}: beneficiary in cooling period",
                correlation_id=correlation_id,
                actor_user_id=principal.user.id,
                transaction_id=txn.id,
                ip_address=ip_address,
            )
            db.commit()
            db.refresh(txn)
            return txn

    if decision == "HOLD":
        txn.status = "ON_HOLD"
        db.add(
            TransactionHold(
                transaction_id=txn.id,
                reason=f"DEV_RISK_GATE_HOLD: {reason}",
                placed_by_user_id=principal.user.id,
            )
        )
        db.add(
            TransactionApproval(
                transaction_id=txn.id,
                approval_level=99,
                approver_user_id=principal.user.id,
                decision="RISK_HELD",
                mfa_verified_at_action=principal.mfa_verified,
                payload_hash_at_decision=txn.payload_hash,
                reason=reason,
            )
        )
        record_audit_log(
            db,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            action="TXN_RISK_HELD",
            resource_type="transaction",
            resource_id=txn.id,
            outcome="SUCCESS",
            ip_address=ip_address,
            correlation_id=correlation_id,
            details={"reason": reason},
        )
        db.commit()
        db.refresh(txn)
        return txn

    # CLEAR_AND_EXECUTE
    db.add(
        TransactionApproval(
            transaction_id=txn.id,
            approval_level=99,
            approver_user_id=principal.user.id,
            decision="RISK_CLEARED",
            mfa_verified_at_action=principal.mfa_verified,
            payload_hash_at_decision=txn.payload_hash,
            reason=reason or "Cleared by authorized analyst (DEV-ONLY Phase 2 Risk Gate)",
        )
    )
    try:
        execute_double_entry_transfer(
            db,
            txn=txn,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
    except LedgerError as exc:
        raise BankingError(exc.message, exc.status_code, exc.code) from exc

    db.commit()
    db.refresh(txn)
    return txn


def release_transaction_hold(
    db: Session,
    *,
    txn: Transaction,
    action: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> Transaction:
    if txn.status != "ON_HOLD":
        raise BankingError("Transaction is not ON_HOLD.", 409)
    if action not in {"RETURN_TO_RISK_REVIEW", "CANCEL"}:
        raise BankingError("Action must be RETURN_TO_RISK_REVIEW or CANCEL.", 400)

    active_holds = (
        db.execute(
            select(TransactionHold).where(
                TransactionHold.transaction_id == txn.id, TransactionHold.status == "ACTIVE"
            )
        )
        .scalars()
        .all()
    )
    now = utc_now()
    for hold in active_holds:
        hold.status = "RELEASED"
        hold.released_by_user_id = principal.user.id
        hold.released_at = now

    txn.status = "RISK_REVIEW" if action == "RETURN_TO_RISK_REVIEW" else "CANCELLED"
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="TXN_HOLD_RELEASED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"action": action, "reason": reason},
    )
    db.commit()
    db.refresh(txn)
    return txn
