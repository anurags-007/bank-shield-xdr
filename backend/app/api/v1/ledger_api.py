"""Double-Entry Ledger Entries, Overview Metrics, and Reconciliation APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.banking.schemas import LedgerEntryOut
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.ledger.service import reconcile_ledger
from app.models.banking import BankAccount, Customer, LedgerEntry, Transaction
from app.models.telemetry import SecurityEvent

router = APIRouter(prefix="/ledger", tags=["Double-Entry Ledger & Reconciliation"])


@router.get("/entries")
def list_ledger_entries(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ledger:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    entry_type: str | None = Query(default=None),
) -> dict:
    stmt = select(LedgerEntry)
    count_stmt = select(func.count(LedgerEntry.id))
    if entry_type in {"DEBIT", "CREDIT"}:
        stmt = stmt.where(LedgerEntry.entry_type == entry_type)
        count_stmt = count_stmt.where(LedgerEntry.entry_type == entry_type)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(LedgerEntry.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [LedgerEntryOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("/reconcile")
def run_reconciliation(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ledger:reconcile"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    return reconcile_ledger(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        ip_address=ip_addr,
        correlation_id=corr_id,
    )


@router.get("/overview")
def banking_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """Real observed database summary for the Banking Overview dashboard."""
    customers_total = db.execute(select(func.count(Customer.id))).scalar_one()
    accounts_total = db.execute(select(func.count(BankAccount.id))).scalar_one()
    txns_total = db.execute(select(func.count(Transaction.id))).scalar_one()
    txns_executed = db.execute(
        select(func.count(Transaction.id)).where(Transaction.status == "EXECUTED")
    ).scalar_one()
    txns_pending = db.execute(
        select(func.count(Transaction.id)).where(
            Transaction.status.in_(["PENDING_APPROVAL", "RISK_REVIEW", "ON_HOLD"])
        )
    ).scalar_one()
    total_volume_paise = (
        db.execute(
            select(func.coalesce(func.sum(Transaction.amount_paise), 0)).where(
                Transaction.status == "EXECUTED"
            )
        ).scalar_one()
        or 0
    )
    events_total = db.execute(select(func.count(SecurityEvent.id))).scalar_one()
    high_events = db.execute(
        select(func.count(SecurityEvent.id)).where(SecurityEvent.severity.in_(["HIGH", "CRITICAL"]))
    ).scalar_one()

    return {
        "customers_total": customers_total,
        "accounts_total": accounts_total,
        "transactions_total": txns_total,
        "transactions_executed": txns_executed,
        "transactions_pending_workflow": txns_pending,
        "executed_volume_paise": int(total_volume_paise),
        "security_events_total": events_total,
        "high_critical_events": high_events,
    }
