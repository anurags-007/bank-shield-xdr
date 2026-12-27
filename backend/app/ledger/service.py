"""Double-entry accounting engine, concurrency protection, reversals, and reconciliation."""

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.security import canonical_sha256, utc_now
from app.models.banking import BankAccount, LedgerAccount, LedgerEntry, Transaction

MAX_SINGLE_TXN_PAISE = 10_000_000_000_000
MAX_ACCOUNT_BALANCE_PAISE = 100_000_000_000_000
MAX_SYSTEM_BALANCE_PAISE = 1_000_000_000_000_000


class LedgerError(Exception):
    """Base domain error for ledger operations."""

    def __init__(self, message: str, status_code: int = 400, code: str = "LEDGER_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def compute_txn_payload_hash(
    *,
    source_account_id: str,
    destination_account_id: str,
    channel: str,
    amount_paise: int,
    purpose: str,
) -> str:
    """Compute immutable SHA-256 fingerprint of core transaction parameters."""
    return canonical_sha256(
        {
            "source_account_id": source_account_id,
            "destination_account_id": destination_account_id,
            "channel": channel,
            "amount_paise": amount_paise,
            "purpose": purpose,
        }
    )


def _lock_accounts_ordered(db: Session, acct_ids: list[str]) -> dict[str, BankAccount]:
    """Load accounts in deterministic sorted order; uses FOR UPDATE on PostgreSQL."""
    is_sqlite = db.bind is not None and db.bind.dialect.name == "sqlite"
    ordered_ids = sorted(set(acct_ids))
    accounts: dict[str, BankAccount] = {}
    for aid in ordered_ids:
        stmt = select(BankAccount).where(BankAccount.id == aid)
        if not is_sqlite:
            stmt = stmt.with_for_update()
        acct = db.execute(stmt).scalar_one_or_none()
        if acct is not None:
            accounts[aid] = acct
    return accounts


def execute_double_entry_transfer(
    db: Session,
    *,
    txn: Transaction,
    actor_user_id: str | None,
    actor_email: str,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system",
    allow_system_funding: bool = False,
) -> list[LedgerEntry]:
    """Execute an atomic double-entry posting for a transaction.

    Enforces:
    - State validation (RISK_REVIEW unless explicit internal treasury funding)
    - Active account checks
    - Daily & single-transaction limits
    - Sufficient funds (unless allow_overdraft=True)
    - Optimistic version concurrency control (cross-DB safe for SQLite & PostgreSQL)
    - Balanced DEBIT + CREDIT LedgerEntry rows in one atomic batch
    """
    if not allow_system_funding and txn.amount_paise > MAX_SINGLE_TXN_PAISE:
        raise LedgerError(
            "Transaction amount exceeds realistic banking single-transaction ceiling.",
            status_code=422,
            code="AMOUNT_CEILING_EXCEEDED",
        )

    if not allow_system_funding and txn.status != "RISK_REVIEW":
        raise LedgerError(
            f"Transaction must be in RISK_REVIEW before execution (current: {txn.status}).",
            status_code=409,
            code="INVALID_STATE_TRANSITION",
        )

    accounts = _lock_accounts_ordered(db, [txn.source_account_id, txn.destination_account_id])
    src_acct = accounts.get(txn.source_account_id)
    dst_acct = accounts.get(txn.destination_account_id)
    if src_acct is None or dst_acct is None:
        raise LedgerError("Source or destination account not found.", status_code=404)

    if src_acct.status != "ACTIVE" or dst_acct.status != "ACTIVE":
        txn.status = "FAILED"
        txn.failure_reason = "ACCOUNT_NOT_ACTIVE"
        emit_security_event(
            db,
            event_type="TRANSACTION_FAILED_INACTIVE_ACCOUNT",
            category="BANKING",
            severity="MEDIUM",
            summary=f"Transaction {txn.txn_reference} failed: inactive account",
            correlation_id=correlation_id,
            actor_user_id=actor_user_id,
            bank_account_id=src_acct.id,
            transaction_id=txn.id,
            ip_address=ip_address,
            metadata={"src_status": src_acct.status, "dst_status": dst_acct.status},
        )
        db.commit()
        raise LedgerError("Source or destination account is not ACTIVE.", status_code=409)

    # Check limits for non-system accounts
    if not allow_system_funding and src_acct.account_type != "INTERNAL_SYSTEM":
        if txn.amount_paise > src_acct.single_txn_limit_paise:
            txn.status = "ON_HOLD"
            txn.failure_reason = "SINGLE_TXN_LIMIT_EXCEEDED"
            emit_security_event(
                db,
                event_type="TRANSACTION_LIMIT_VIOLATION",
                category="BANKING",
                severity="HIGH",
                summary=f"Single transaction limit exceeded on {src_acct.account_number}",
                correlation_id=correlation_id,
                actor_user_id=actor_user_id,
                bank_account_id=src_acct.id,
                transaction_id=txn.id,
                ip_address=ip_address,
                metadata={
                    "amount_paise": txn.amount_paise,
                    "single_limit_paise": src_acct.single_txn_limit_paise,
                },
            )
            record_audit_log(
                db,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                action="TXN_LIMIT_VIOLATION",
                resource_type="transaction",
                resource_id=txn.id,
                outcome="BLOCKED",
                ip_address=ip_address,
                correlation_id=correlation_id,
                details={"limit_type": "single_txn", "amount_paise": txn.amount_paise},
            )
            db.commit()
            raise LedgerError(
                "Transaction exceeds account single-transaction limit.",
                status_code=422,
                code="TXN_LIMIT_EXCEEDED",
            )

        day_start = utc_now().replace(hour=0, minute=0, second=0, microsecond=0)
        daily_spent = (
            db.execute(
                select(func.coalesce(func.sum(Transaction.amount_paise), 0)).where(
                    Transaction.source_account_id == src_acct.id,
                    Transaction.status == "EXECUTED",
                    Transaction.executed_at >= day_start,
                )
            ).scalar_one()
            or 0
        )
        if daily_spent + txn.amount_paise > src_acct.daily_limit_paise:
            txn.status = "ON_HOLD"
            txn.failure_reason = "DAILY_LIMIT_EXCEEDED"
            emit_security_event(
                db,
                event_type="TRANSACTION_LIMIT_VIOLATION",
                category="BANKING",
                severity="HIGH",
                summary=f"Daily transaction limit exceeded on {src_acct.account_number}",
                correlation_id=correlation_id,
                actor_user_id=actor_user_id,
                bank_account_id=src_acct.id,
                transaction_id=txn.id,
                ip_address=ip_address,
                metadata={
                    "daily_spent_paise": daily_spent,
                    "amount_paise": txn.amount_paise,
                    "daily_limit_paise": src_acct.daily_limit_paise,
                },
            )
            db.commit()
            raise LedgerError(
                "Transaction exceeds account daily transaction limit.",
                status_code=422,
                code="DAILY_LIMIT_EXCEEDED",
            )

    # Sufficient funds check
    if not src_acct.allow_overdraft and src_acct.balance_paise < txn.amount_paise:
        txn.status = "FAILED"
        txn.failure_reason = "INSUFFICIENT_FUNDS"
        emit_security_event(
            db,
            event_type="INSUFFICIENT_FUNDS",
            category="BANKING",
            severity="MEDIUM",
            summary=f"Insufficient funds for {txn.txn_reference} on {src_acct.account_number}",
            correlation_id=correlation_id,
            actor_user_id=actor_user_id,
            bank_account_id=src_acct.id,
            transaction_id=txn.id,
            ip_address=ip_address,
            metadata={
                "balance_paise": src_acct.balance_paise,
                "requested_paise": txn.amount_paise,
            },
        )
        record_audit_log(
            db,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="TXN_FAILED_INSUFFICIENT_FUNDS",
            resource_type="transaction",
            resource_id=txn.id,
            outcome="FAILURE",
            ip_address=ip_address,
            correlation_id=correlation_id,
        )
        db.commit()
        raise LedgerError(
            "Insufficient account balance.", status_code=422, code="INSUFFICIENT_FUNDS"
        )

    src_ledger = db.execute(
        select(LedgerAccount).where(LedgerAccount.bank_account_id == src_acct.id)
    ).scalar_one_or_none()
    dst_ledger = db.execute(
        select(LedgerAccount).where(LedgerAccount.bank_account_id == dst_acct.id)
    ).scalar_one_or_none()
    if src_ledger is None or dst_ledger is None:
        raise LedgerError("Missing backing ledger account.", status_code=500)

    # Optimistic concurrency update on both BankAccounts + Transaction
    new_src_balance = src_acct.balance_paise - txn.amount_paise
    new_dst_balance = dst_acct.balance_paise + txn.amount_paise
    max_dst = (
        MAX_SYSTEM_BALANCE_PAISE
        if dst_acct.account_type == "INTERNAL_SYSTEM"
        else MAX_ACCOUNT_BALANCE_PAISE
    )
    if new_dst_balance > max_dst or abs(new_src_balance) > MAX_SYSTEM_BALANCE_PAISE:
        raise LedgerError(
            "Cumulative account balance ceiling exceeded (signed 64-bit safety limit).",
            status_code=422,
            code="BALANCE_CEILING_EXCEEDED",
        )
    now = utc_now()

    res_src = db.execute(
        update(BankAccount)
        .where(
            BankAccount.id == src_acct.id,
            BankAccount.version == src_acct.version,
        )
        .values(balance_paise=new_src_balance, version=src_acct.version + 1, updated_at=now)
    )
    res_dst = db.execute(
        update(BankAccount)
        .where(
            BankAccount.id == dst_acct.id,
            BankAccount.version == dst_acct.version,
        )
        .values(balance_paise=new_dst_balance, version=dst_acct.version + 1, updated_at=now)
    )
    res_txn = db.execute(
        update(Transaction)
        .where(Transaction.id == txn.id, Transaction.version == txn.version)
        .values(
            status="EXECUTED",
            executed_at=now,
            version=txn.version + 1,
            updated_at=now,
        )
    )

    if res_src.rowcount != 1 or res_dst.rowcount != 1 or res_txn.rowcount != 1:
        db.rollback()
        raise LedgerError(
            "Concurrent modification detected; transaction safely rolled back.",
            status_code=409,
            code="CONCURRENCY_CONFLICT",
        )

    src_ledger.balance_paise = new_src_balance
    dst_ledger.balance_paise = new_dst_balance

    batch_id = str(uuid.uuid4())
    debit_entry = LedgerEntry(
        journal_batch_id=batch_id,
        transaction_id=txn.id,
        ledger_account_id=src_ledger.id,
        entry_type="DEBIT",
        amount_paise=txn.amount_paise,
        running_balance_paise=new_src_balance,
        description=f"DEBIT {txn.channel} {txn.txn_reference}: {txn.purpose[:100]}",
        created_at=now,
    )
    credit_entry = LedgerEntry(
        journal_batch_id=batch_id,
        transaction_id=txn.id,
        ledger_account_id=dst_ledger.id,
        entry_type="CREDIT",
        amount_paise=txn.amount_paise,
        running_balance_paise=new_dst_balance,
        description=f"CREDIT {txn.channel} {txn.txn_reference}: {txn.purpose[:100]}",
        created_at=now,
    )
    db.add_all([debit_entry, credit_entry])

    # Refresh ORM instances in session
    db.expire(src_acct)
    db.expire(dst_acct)
    db.expire(txn)

    emit_security_event(
        db,
        event_type="TRANSACTION_EXECUTED",
        category="LEDGER",
        severity="INFO",
        summary=(
            f"Executed {txn.channel} {txn.txn_reference} for {txn.amount_paise} paise "
            f"({src_acct.account_number} -> {dst_acct.account_number})"
        ),
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=src_acct.customer_id,
        bank_account_id=src_acct.id,
        transaction_id=txn.id,
        ip_address=ip_address,
        metadata={
            "journal_batch_id": batch_id,
            "amount_paise": txn.amount_paise,
            "channel": txn.channel,
        },
        synthetic_label=txn.synthetic_label,
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="TXN_EXECUTED",
        resource_type="transaction",
        resource_id=txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"journal_batch_id": batch_id, "amount_paise": txn.amount_paise},
    )
    return [debit_entry, credit_entry]


def reverse_executed_transaction(
    db: Session,
    *,
    original_txn: Transaction,
    reason: str,
    actor_user_id: str,
    actor_email: str,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system",
) -> Transaction:
    """Create a compensating reversal transaction and balanced offsetting ledger entries."""
    if original_txn.status != "EXECUTED":
        raise LedgerError("Only EXECUTED transactions can be reversed.", status_code=409)
    if original_txn.reversed_by_txn_id is not None or original_txn.is_reversal:
        raise LedgerError("Transaction has already been reversed or is itself a reversal.", 409)

    # Atomic state claim prevents concurrent reversal race creating duplicate IntegrityError 500s
    claim_res = db.execute(
        update(Transaction)
        .where(
            Transaction.id == original_txn.id,
            Transaction.status == "EXECUTED",
            Transaction.reversed_by_txn_id.is_(None),
            Transaction.version == original_txn.version,
        )
        .values(status="REVERSING", version=original_txn.version + 1, updated_at=utc_now())
    )
    if claim_res.rowcount != 1:
        db.rollback()
        raise LedgerError(
            "Transaction reversal conflict: already reversed or concurrently modified.",
            status_code=409,
        )
    db.expire(original_txn)

    reversal_ref = f"REV-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now()
    reversal_txn = Transaction(
        txn_reference=reversal_ref,
        idempotency_key=f"rev-{original_txn.id}",
        source_account_id=original_txn.destination_account_id,
        destination_account_id=original_txn.source_account_id,
        channel=original_txn.channel,
        amount_paise=original_txn.amount_paise,
        currency=original_txn.currency,
        purpose=f"Reversal of {original_txn.txn_reference}: {reason[:120]}",
        status="RISK_REVIEW",
        requires_dual_approval=False,
        required_approval_levels=1,
        current_approval_level=1,
        payload_hash=compute_txn_payload_hash(
            source_account_id=original_txn.destination_account_id,
            destination_account_id=original_txn.source_account_id,
            channel=original_txn.channel,
            amount_paise=original_txn.amount_paise,
            purpose=f"Reversal of {original_txn.txn_reference}",
        ),
        created_by_user_id=actor_user_id,
        submitted_at=now,
        is_reversal=True,
        is_synthetic=True,
    )
    try:
        db.add(reversal_txn)
        db.flush()

        execute_double_entry_transfer(
            db,
            txn=reversal_txn,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            ip_address=ip_address,
            correlation_id=correlation_id,
            allow_system_funding=True,
        )

        original_txn.reversed_by_txn_id = reversal_txn.id
        original_txn.status = "EXECUTED"
    except IntegrityError as exc:
        db.rollback()
        raise LedgerError("Transaction has already been reversed.", status_code=409) from exc
    emit_security_event(
        db,
        event_type="TRANSACTION_REVERSED",
        category="LEDGER",
        severity="MEDIUM",
        summary=f"Reversed {original_txn.txn_reference} via {reversal_ref}: {reason[:100]}",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        transaction_id=original_txn.id,
        ip_address=ip_address,
        metadata={"reversal_txn_id": reversal_txn.id, "reason": reason},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="TXN_REVERSED",
        resource_type="transaction",
        resource_id=original_txn.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"reversal_txn_id": reversal_txn.id, "reason": reason},
    )
    db.commit()
    db.refresh(reversal_txn)
    return reversal_txn


def reconcile_ledger(
    db: Session,
    *,
    actor_user_id: str | None = None,
    actor_email: str = "system",
    ip_address: str = "127.0.0.1",
    correlation_id: str = "reconcile",
) -> dict[str, Any]:
    """Verify double-entry journal parity and BankAccount <-> LedgerAccount balance parity."""
    # 1. Global DEBIT vs CREDIT sum
    totals = db.execute(
        select(
            func.coalesce(
                func.sum(
                    case((LedgerEntry.entry_type == "DEBIT", LedgerEntry.amount_paise), else_=0)
                ),
                0,
            ),
            func.coalesce(
                func.sum(
                    case((LedgerEntry.entry_type == "CREDIT", LedgerEntry.amount_paise), else_=0)
                ),
                0,
            ),
        )
    ).one()
    total_debits = int(totals[0] or 0)
    total_credits = int(totals[1] or 0)

    # 2. Per-batch parity
    batch_rows = db.execute(
        select(
            LedgerEntry.journal_batch_id,
            func.sum(case((LedgerEntry.entry_type == "DEBIT", LedgerEntry.amount_paise), else_=0)),
            func.sum(case((LedgerEntry.entry_type == "CREDIT", LedgerEntry.amount_paise), else_=0)),
        ).group_by(LedgerEntry.journal_batch_id)
    ).all()
    unbalanced_batches = [b for b, d, c in batch_rows if int(d or 0) != int(c or 0)]

    # 3. BankAccount vs LedgerAccount vs Sum(LedgerEntries) parity
    acct_rows = db.execute(
        select(BankAccount, LedgerAccount).join(
            LedgerAccount, LedgerAccount.bank_account_id == BankAccount.id
        )
    ).all()

    entry_sums = {
        row[0]: int(row[1] or 0)
        for row in db.execute(
            select(
                LedgerEntry.ledger_account_id,
                func.sum(
                    case(
                        (LedgerEntry.entry_type == "CREDIT", LedgerEntry.amount_paise),
                        else_=-LedgerEntry.amount_paise,
                    )
                ),
            ).group_by(LedgerEntry.ledger_account_id)
        ).all()
    }

    mismatches: list[dict[str, Any]] = []
    for bank_acct, ledger_acct in acct_rows:
        computed_from_entries = entry_sums.get(ledger_acct.id, 0)
        if (
            bank_acct.balance_paise != ledger_acct.balance_paise
            or bank_acct.balance_paise != computed_from_entries
        ):
            mismatches.append(
                {
                    "account_number": bank_acct.account_number,
                    "bank_balance_paise": bank_acct.balance_paise,
                    "ledger_balance_paise": ledger_acct.balance_paise,
                    "computed_entries_paise": computed_from_entries,
                }
            )

    balanced = (total_debits == total_credits) and not unbalanced_batches and not mismatches
    result = {
        "balanced": balanced,
        "total_debits_paise": total_debits,
        "total_credits_paise": total_credits,
        "batches_checked": len(batch_rows),
        "unbalanced_batches": unbalanced_batches,
        "accounts_checked": len(acct_rows),
        "account_mismatches": mismatches,
        "checked_at": utc_now().isoformat(),
    }

    if not balanced:
        emit_security_event(
            db,
            event_type="LEDGER_RECONCILIATION_FAILED",
            category="LEDGER",
            severity="CRITICAL",
            summary="Ledger reconciliation detected balance or double-entry mismatch!",
            correlation_id=correlation_id,
            actor_user_id=actor_user_id,
            ip_address=ip_address,
            metadata=result,
        )
        record_audit_log(
            db,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="LEDGER_RECONCILIATION_FAILED",
            resource_type="ledger",
            outcome="ALERT",
            ip_address=ip_address,
            correlation_id=correlation_id,
            details=result,
        )
    else:
        record_audit_log(
            db,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="LEDGER_RECONCILIATION_PASSED",
            resource_type="ledger",
            outcome="SUCCESS",
            ip_address=ip_address,
            correlation_id=correlation_id,
            details={
                "total_debits_paise": total_debits,
                "accounts_checked": len(acct_rows),
            },
        )
    db.commit()
    return result


def compute_treasury_funding_txn(
    db: Session,
    *,
    destination_account: BankAccount,
    amount_paise: int,
    purpose: str,
    actor_user_id: str | None,
    actor_email: str,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system-funding",
    created_at: datetime | None = None,
) -> Transaction:
    """Fund a synthetic customer account via balanced double-entry from SYS-TREASURY-001."""
    treasury = db.execute(
        select(BankAccount).where(BankAccount.account_number == "SIM000000000001")
    ).scalar_one_or_none()
    if treasury is None:
        raise LedgerError("Synthetic Treasury account SYS-TREASURY-001 is missing.", 500)
    if destination_account.id == treasury.id:
        raise LedgerError("Cannot fund treasury from itself.", 400)

    now = created_at or utc_now()
    txn = Transaction(
        txn_reference=f"FUND-{uuid.uuid4().hex[:12].upper()}",
        idempotency_key=f"fund-{uuid.uuid4().hex}",
        source_account_id=treasury.id,
        destination_account_id=destination_account.id,
        channel="INTERNAL",
        amount_paise=amount_paise,
        currency="INR",
        purpose=purpose,
        status="RISK_REVIEW",
        requires_dual_approval=False,
        required_approval_levels=1,
        current_approval_level=1,
        payload_hash=compute_txn_payload_hash(
            source_account_id=treasury.id,
            destination_account_id=destination_account.id,
            channel="INTERNAL",
            amount_paise=amount_paise,
            purpose=purpose,
        ),
        created_by_user_id=actor_user_id,
        submitted_at=now,
        is_synthetic=True,
        created_at=now,
    )
    db.add(txn)
    db.flush()
    execute_double_entry_transfer(
        db,
        txn=txn,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        correlation_id=correlation_id,
        allow_system_funding=True,
    )
    return txn


def default_approval_expiry() -> datetime:
    return utc_now() + timedelta(hours=24)
