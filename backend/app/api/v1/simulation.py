"""Synthetic Banking Data Generator API."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.banking.schemas import GenerateDatasetRequest
from app.banking.synthetic_generator import PROFILES, generate_synthetic_dataset
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions

router = APIRouter(prefix="/simulation", tags=["Synthetic Data Generator"])


@router.get("/profiles")
def list_profiles(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
) -> list[dict]:
    return [
        {
            "name": p.name,
            "customers": p.customers,
            "accounts": p.accounts,
            "employees": p.employees,
            "devices": p.devices,
            "transactions": p.transactions,
            "security_events": p.security_events,
        }
        for p in PROFILES.values()
    ]


@router.post("/generate")
def run_synthetic_generation(
    payload: GenerateDatasetRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("simulation:run"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    settings = get_settings()
    if settings.operating_mode == "LIVE" or not settings.simulation_mode:
        raise HTTPException(
            status_code=403,
            detail="Synthetic dataset generation is disabled in LIVE operating mode.",
        )
    corr_id = getattr(request.state, "correlation_id", "unknown")
    return generate_synthetic_dataset(
        db,
        profile_name=payload.profile,
        seed=payload.seed,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        correlation_id=corr_id,
    )
