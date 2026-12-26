"""Bank Accounts, Balances, Status Management, and Treasury Funding APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.banking import service as banking_service
from app.banking.schemas import (
    BankAccountOut,
    CreateAccountRequest,
    FundAccountRequest,
    LedgerEntryOut,
    UpdateAccountStatusRequest,
)
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.ledger.service import LedgerError, compute_treasury_funding_txn
from app.models.banking import BankAccount, Customer, LedgerAccount, LedgerEntry

router = APIRouter(prefix="/accounts", tags=["Virtual Banking — Accounts"])


def _req_meta(request: Request) -> tuple[str, str]:
    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    return ip_addr, corr_id


@router.get("")
def list_accounts(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=64),
) -> dict:
    stmt = select(BankAccount)
    count_stmt = select(func.count(BankAccount.id))

    if set(principal.roles) == {"simulated_customer"}:
        own_cust_ids = select(Customer.id).where(Customer.user_id == principal.user.id)
        stmt = stmt.where(BankAccount.customer_id.in_(own_cust_ids))
        count_stmt = count_stmt.where(BankAccount.customer_id.in_(own_cust_ids))

    if status_filter:
        stmt = stmt.where(BankAccount.status == status_filter)
        count_stmt = count_stmt.where(BankAccount.status == status_filter)

    if search and search.strip():
        q = f"%{search.strip()}%"
        stmt = stmt.where(BankAccount.account_number.ilike(q))
        count_stmt = count_stmt.where(BankAccount.account_number.ilike(q))

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(BankAccount.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [BankAccountOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("", response_model=BankAccountOut, status_code=status.HTTP_201_CREATED)
def create_account(
    payload: CreateAccountRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> BankAccountOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.create_bank_account(
            db,
            customer_id=payload.customer_id,
            account_type=payload.account_type,
            initial_deposit_paise=payload.initial_deposit_paise,
            daily_limit_paise=payload.daily_limit_paise,
            single_txn_limit_paise=payload.single_txn_limit_paise,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except (banking_service.BankingError, LedgerError) as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return BankAccountOut.model_validate(acct, from_attributes=True)


@router.get("/{account_id}", response_model=BankAccountOut)
def get_account(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> BankAccountOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return BankAccountOut.model_validate(acct, from_attributes=True)


@router.post("/{account_id}/status", response_model=BankAccountOut)
def update_account_status(
    account_id: str,
    payload: UpdateAccountStatusRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> BankAccountOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
        updated = banking_service.update_account_status(
            db,
            account=acct,
            new_status=payload.status,
            reason=payload.reason,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return BankAccountOut.model_validate(updated, from_attributes=True)


@router.post("/{account_id}/fund", response_model=BankAccountOut)
def fund_synthetic_account(
    account_id: str,
    payload: FundAccountRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> BankAccountOut:
    ip_addr, corr_id = _req_meta(request)
    acct = db.get(BankAccount, account_id)
    if acct is None:
        raise HTTPException(status_code=404, detail="Bank account not found.")
    try:
        compute_treasury_funding_txn(
            db,
            destination_account=acct,
            amount_paise=payload.amount_paise,
            purpose=payload.purpose,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
        db.commit()
        db.refresh(acct)
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return BankAccountOut.model_validate(acct, from_attributes=True)


@router.get("/{account_id}/ledger", response_model=list[LedgerEntryOut])
def get_account_ledger(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("accounts:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[LedgerEntryOut]:
    ip_addr, corr_id = _req_meta(request)
    try:
        banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    ledger_acct = db.execute(
        select(LedgerAccount).where(LedgerAccount.bank_account_id == account_id)
    ).scalar_one_or_none()
    if ledger_acct is None:
        return []

    rows = (
        db.execute(
            select(LedgerEntry)
            .where(LedgerEntry.ledger_account_id == ledger_acct.id)
            .order_by(LedgerEntry.created_at.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    return [LedgerEntryOut.model_validate(r, from_attributes=True) for r in rows]
