"""Synthetic Customers, KYC, and Device Registration APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.banking import service as banking_service
from app.banking.schemas import (
    CreateCustomerRequest,
    CustomerOut,
    DeviceOut,
    RegisterDeviceRequest,
)
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.models.banking import Customer, Device

router = APIRouter(prefix="/customers", tags=["Virtual Banking — Customers"])


def _req_meta(request: Request) -> tuple[str, str]:
    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    return ip_addr, corr_id


@router.get("")
def list_customers(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("customers:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    search: str | None = Query(default=None, max_length=120),
) -> dict:
    stmt = select(Customer)
    count_stmt = select(func.count(Customer.id))

    # Object-level scoping for simulated_customer role
    if set(principal.roles) == {"simulated_customer"}:
        stmt = stmt.where(Customer.user_id == principal.user.id)
        count_stmt = count_stmt.where(Customer.user_id == principal.user.id)

    if search and search.strip():
        q = f"%{search.strip()}%"
        cond = (
            Customer.full_name.ilike(q) | Customer.customer_code.ilike(q) | Customer.email.ilike(q)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(Customer.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [CustomerOut.model_validate(r, from_attributes=True) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("", response_model=CustomerOut, status_code=status.HTTP_201_CREATED)
def create_customer(
    payload: CreateCustomerRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("customers:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> CustomerOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        cust = banking_service.create_customer(
            db,
            full_name=payload.full_name,
            email=payload.email,
            phone_masked=payload.phone_masked,
            pan_masked=payload.pan_masked,
            segment=payload.segment,
            kyc_status=payload.kyc_status,
            kyc_risk_tier=payload.kyc_risk_tier,
            city=payload.city,
            state=payload.state,
            occupation=payload.occupation,
            monthly_income_paise=payload.monthly_income_paise,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return CustomerOut.model_validate(cust, from_attributes=True)


@router.get("/{customer_id}", response_model=CustomerOut)
def get_customer(
    customer_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("customers:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> CustomerOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        cust = banking_service.assert_customer_access(
            db, principal, customer_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return CustomerOut.model_validate(cust, from_attributes=True)


@router.get("/{customer_id}/devices", response_model=list[DeviceOut])
def list_customer_devices(
    customer_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("customers:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[DeviceOut]:
    ip_addr, corr_id = _req_meta(request)
    try:
        banking_service.assert_customer_access(
            db, principal, customer_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    rows = (
        db.execute(
            select(Device)
            .where(Device.customer_id == customer_id)
            .order_by(Device.registered_at.desc())
        )
        .scalars()
        .all()
    )
    return [DeviceOut.model_validate(r, from_attributes=True) for r in rows]


@router.post(
    "/{customer_id}/devices", response_model=DeviceOut, status_code=status.HTTP_201_CREATED
)
def register_customer_device(
    customer_id: str,
    payload: RegisterDeviceRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("customers:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> DeviceOut:
    ip_addr, corr_id = _req_meta(request)
    try:
        banking_service.assert_customer_access(
            db, principal, customer_id, ip_address=ip_addr, correlation_id=corr_id
        )
        dev = banking_service.register_device(
            db,
            customer_id=customer_id,
            device_fingerprint=payload.device_fingerprint,
            device_name=payload.device_name,
            os_family=payload.os_family,
            ip_address=ip_addr,
            actor_user_id=principal.user.id,
            correlation_id=corr_id,
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return DeviceOut.model_validate(dev, from_attributes=True)
