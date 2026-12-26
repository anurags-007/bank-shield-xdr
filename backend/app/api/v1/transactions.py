"""Transactions, Maker-Checker Approvals, Risk Review, Holds, and Reversals APIs."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.banking import service as banking_service
from app.banking.schemas import (
    ApprovalDecisionRequest,
    CreateTransactionRequest,
    LedgerEntryOut,
    ModifyTransactionRequest,
    ReleaseHoldRequest,
    ReverseTransactionRequest,
    RiskReviewDecisionRequest,
    TransactionApprovalOut,
    TransactionOut,
)
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.ledger.service import LedgerError, reverse_executed_transaction
from app.models.banking import (
    BankAccount,
    Customer,
    LedgerEntry,
    Transaction,
    TransactionApproval,
    TransactionHold,
)

router = APIRouter(tags=["Transactions & Maker-Checker"])


def _req_meta(request: Request) -> tuple[str, str]:
    return (
        request.client.host if request.client else "127.0.0.1",
        getattr(request.state, "correlation_id", "unknown"),
    )


def _assert_txn_read_access(
    db: Session, principal: AuthenticatedPrincipal, txn: Transaction, ip: str, corr: str
) -> None:
    if set(principal.roles) == {"simulated_customer"}:
        own_acct_ids = set(
            db.execute(
                select(BankAccount.id)
                .join(Customer, Customer.id == BankAccount.customer_id)
                .where(Customer.user_id == principal.user.id)
            ).scalars()
        )
        if (
            txn.source_account_id not in own_acct_ids
            and txn.destination_account_id not in own_acct_ids
        ):
            raise HTTPException(status_code=403, detail="Access denied to transaction.")


@router.get("/transactions")
def list_transactions(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("transactions:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status"),
    channel: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=64),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
) -> dict:
    stmt = select(Transaction)
    count_stmt = select(func.count(Transaction.id))

    if set(principal.roles) == {"simulated_customer"}:
        own_acct_ids = (
            select(BankAccount.id)
            .join(Customer, Customer.id == BankAccount.customer_id)
            .where(Customer.user_id == principal.user.id)
        )
        cond = Transaction.source_account_id.in_(
            own_acct_ids
        ) | Transaction.destination_account_id.in_(own_acct_ids)
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    if status_filter:
        stmt = stmt.where(Transaction.status == status_filter)
        count_stmt = count_stmt.where(Transaction.status == status_filter)
    if channel:
        stmt = stmt.where(Transaction.channel == channel)
        count_stmt = count_stmt.where(Transaction.channel == channel)
    if search and search.strip():
        q = f"%{search.strip()}%"
        cond = Transaction.txn_reference.ilike(q) | Transaction.purpose.ilike(q)
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if date_from:
        stmt = stmt.where(Transaction.created_at >= date_from)
        count_stmt = count_stmt.where(Transaction.created_at >= date_from)
    if date_to:
        stmt = stmt.where(Transaction.created_at <= date_to)
        count_stmt = count_stmt.where(Transaction.created_at <= date_to)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(Transaction.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [TransactionOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("/transactions", response_model=TransactionOut, status_code=status.HTTP_201_CREATED)
def create_transaction(
    payload: CreateTransactionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:create"))
    ],
    db: Annotated[Session, Depends(get_db)],
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    idem_key = idempotency_key_header or payload.idempotency_key or str(uuid.uuid4())
    try:
        txn, _ = banking_service.create_transaction_draft(
            db,
            principal=principal,
            source_account_id=payload.source_account_id,
            destination_account_id=payload.destination_account_id,
            channel=payload.channel,
            amount_paise=payload.amount_paise,
            purpose=payload.purpose,
            idempotency_key=idem_key,
            beneficiary_id=payload.beneficiary_id,
            device_id=payload.device_id,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(txn, from_attributes=True)


@router.get("/transactions/{txn_id}")
def get_transaction_detail(
    txn_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("transactions:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    _assert_txn_read_access(db, principal, txn, ip_addr, corr_id)

    approvals = (
        db.execute(
            select(TransactionApproval)
            .where(TransactionApproval.transaction_id == txn.id)
            .order_by(TransactionApproval.created_at.asc())
        )
        .scalars()
        .all()
    )
    holds = (
        db.execute(
            select(TransactionHold)
            .where(TransactionHold.transaction_id == txn.id)
            .order_by(TransactionHold.created_at.asc())
        )
        .scalars()
        .all()
    )
    entries = (
        db.execute(
            select(LedgerEntry)
            .where(LedgerEntry.transaction_id == txn.id)
            .order_by(LedgerEntry.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {
        "transaction": TransactionOut.model_validate(txn, from_attributes=True),
        "approvals": [
            TransactionApprovalOut.model_validate(a, from_attributes=True) for a in approvals
        ],
        "holds": [
            {
                "id": h.id,
                "reason": h.reason,
                "status": h.status,
                "created_at": h.created_at.isoformat(),
                "released_at": h.released_at.isoformat() if h.released_at else None,
            }
            for h in holds
        ],
        "ledger_entries": [LedgerEntryOut.model_validate(e, from_attributes=True) for e in entries],
    }


@router.patch("/transactions/{txn_id}", response_model=TransactionOut)
def modify_transaction(
    txn_id: str,
    payload: ModifyTransactionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:create"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.modify_transaction_amount_or_purpose(
            db,
            txn=txn,
            amount_paise=payload.amount_paise,
            purpose=payload.purpose,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/submit", response_model=TransactionOut)
def submit_transaction(
    txn_id: str,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:submit"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.submit_transaction(
            db, txn=txn, principal=principal, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/approve", response_model=TransactionOut)
def approve_transaction(
    txn_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:approve"))
    ],
    db: Annotated[Session, Depends(get_db)],
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.approve_or_reject_transaction(
            db,
            txn=txn,
            decision="APPROVED",
            reason=payload.reason,
            expected_payload_hash=payload.expected_payload_hash,
            approval_idempotency_key=idempotency_key_header,
            totp_code=payload.totp_code,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/reject", response_model=TransactionOut)
def reject_transaction(
    txn_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:reject"))
    ],
    db: Annotated[Session, Depends(get_db)],
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.approve_or_reject_transaction(
            db,
            txn=txn,
            decision="REJECTED",
            reason=payload.reason,
            expected_payload_hash=payload.expected_payload_hash,
            approval_idempotency_key=idempotency_key_header,
            totp_code=payload.totp_code,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/risk-review", response_model=TransactionOut)
def risk_review_transaction(
    txn_id: str,
    payload: RiskReviewDecisionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:risk_review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> TransactionOut:
    """DEV-ONLY Phase 2 Risk Review Gate requiring authorized analyst/manager clearance."""
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.evaluate_and_resolve_risk_review(
            db,
            txn=txn,
            decision=payload.decision,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/holds/release", response_model=TransactionOut)
def release_hold(
    txn_id: str,
    payload: ReleaseHoldRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:risk_review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        updated = banking_service.release_transaction_hold(
            db,
            txn=txn,
            action=payload.action,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(updated, from_attributes=True)


@router.post("/transactions/{txn_id}/reverse", response_model=TransactionOut)
def reverse_transaction(
    txn_id: str,
    payload: ReverseTransactionRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("transactions:reverse"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> TransactionOut:
    ip_addr, corr_id = _req_meta(request)
    txn = db.get(Transaction, txn_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    try:
        rev = reverse_executed_transaction(
            db,
            original_txn=txn,
            reason=payload.reason,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return TransactionOut.model_validate(rev, from_attributes=True)


@router.get("/approvals/pending")
def list_pending_approvals(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("transactions:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    stmt = select(Transaction).where(
        Transaction.status.in_(["PENDING_APPROVAL", "RISK_REVIEW", "ON_HOLD"])
    )
    total = db.execute(
        select(func.count(Transaction.id)).where(
            Transaction.status.in_(["PENDING_APPROVAL", "RISK_REVIEW", "ON_HOLD"])
        )
    ).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(Transaction.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [TransactionOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/approvals/history", response_model=list[TransactionApprovalOut])
def list_approval_history(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("transactions:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[TransactionApprovalOut]:
    rows = (
        db.execute(
            select(TransactionApproval).order_by(TransactionApproval.created_at.desc()).limit(100)
        )
        .scalars()
        .all()
    )
    return [TransactionApprovalOut.model_validate(r, from_attributes=True) for r in rows]
