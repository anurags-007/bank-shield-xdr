"""Beneficiary Registration & Cooling-Period Approval APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.banking import service as banking_service
from app.banking.schemas import BeneficiaryOut, CreateBeneficiaryRequest
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.models.banking import Beneficiary, Customer

router = APIRouter(prefix="/beneficiaries", tags=["Virtual Banking — Beneficiaries"])


def _req_meta(request: Request) -> tuple[str, str]:
    return (
        request.client.host if request.client else "127.0.0.1",
        getattr(request.state, "correlation_id", "unknown"),
    )


@router.get("")
def list_beneficiaries(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("beneficiaries:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
    customer_id: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    stmt = select(Beneficiary)
    count_stmt = select(func.count(Beneficiary.id))

    if set(principal.roles) == {"simulated_customer"}:
        own_cust_ids = select(Customer.id).where(Customer.user_id == principal.user.id)
        stmt = stmt.where(Beneficiary.customer_id.in_(own_cust_ids))
        count_stmt = count_stmt.where(Beneficiary.customer_id.in_(own_cust_ids))

    if customer_id:
        stmt = stmt.where(Beneficiary.customer_id == customer_id)
        count_stmt = count_stmt.where(Beneficiary.customer_id == customer_id)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(Beneficiary.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [BeneficiaryOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("", response_model=BeneficiaryOut, status_code=status.HTTP_201_CREATED)
def create_beneficiary(
    payload: CreateBeneficiaryRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("beneficiaries:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> BeneficiaryOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        banking_service.assert_customer_access(
            db, principal, payload.customer_id, ip_address=ip_addr, correlation_id=corr_id
        )
        ben = banking_service.create_beneficiary(
            db,
            customer_id=payload.customer_id,
            beneficiary_name=payload.beneficiary_name,
            account_number=payload.account_number,
            ifsc_code=payload.ifsc_code,
            upi_vpa=payload.upi_vpa,
            cooling_minutes=payload.cooling_minutes,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return BeneficiaryOut.model_validate(ben, from_attributes=True)


@router.post("/{beneficiary_id}/approve", response_model=BeneficiaryOut)
def approve_beneficiary(
    beneficiary_id: str,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("beneficiaries:approve"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> BeneficiaryOut:
    ip_addr, corr_id = _req_meta(request)
    ben = db.get(Beneficiary, beneficiary_id)
    if ben is None:
        raise HTTPException(status_code=404, detail="Beneficiary not found.")
    updated = banking_service.approve_beneficiary(
        db,
        beneficiary=ben,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    return BeneficiaryOut.model_validate(updated, from_attributes=True)
