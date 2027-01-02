"""Server-enforced multi-tenant organization boundary helpers & PostgreSQL RLS session context."""

from __future__ import annotations

import re

from fastapi import HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.models.iam import Organization

DEFAULT_ORG_ID = "default-org"
_SAFE_ORG_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def validate_org_id_format(org_id: str) -> str:
    cleaned = org_id.strip()
    if not _SAFE_ORG_ID_RE.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid organization identifier format.",
        )
    return cleaned


def ensure_default_organization(db: Session) -> Organization:
    org = db.get(Organization, DEFAULT_ORG_ID)
    if org is None:
        org = Organization(
            id=DEFAULT_ORG_ID,
            slug="default",
            name="BANK-SHIELD Default Lab Organization",
            status="ACTIVE",
            plan_tier="ENTERPRISE_LAB",
            retention_days=90,
        )
        db.add(org)
        db.flush()
    return org


def apply_pg_tenant_rls_context(db: Session, org_id: str) -> None:
    """Bind PostgreSQL session-local `app.current_org_id` for database-level Row-Level Security."""
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    if org_id != "*" and not _SAFE_ORG_ID_RE.match(org_id):
        raise ValueError("Refusing unsafe org_id for RLS context.")
    db.execute(text("SELECT set_config('app.current_org_id', :org_id, true)"), {"org_id": org_id})


def resolve_effective_org_id(
    *,
    db: Session,
    principal_org_id: str,
    principal_roles: list[str],
    actor_user_id: str,
    actor_email: str,
    request: Request | None = None,
    requested_org_id: str | None = None,
) -> str:
    """Enforce tenant isolation: never trust client-supplied org IDs without authorization."""
    hdr_org = (
        request.headers.get("X-Organization-ID", "").strip()
        if request is not None
        else ""
    )
    claimed = (requested_org_id or hdr_org or "").strip()
    if not claimed or claimed == principal_org_id:
        apply_pg_tenant_rls_context(db, principal_org_id)
        return principal_org_id

    if "super_admin" in principal_roles and claimed:
        valid = validate_org_id_format(claimed)
        org = db.get(Organization, valid)
        if org is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Requested organization does not exist.",
            )
        apply_pg_tenant_rls_context(db, valid)
        return valid

    ip_addr = request.client.host if (request and request.client) else "127.0.0.1"
    corr_id = (
        getattr(request.state, "correlation_id", "tenant-guard")
        if request is not None
        else "tenant-guard"
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="CROSS_TENANT_ACCESS_BLOCKED",
        resource_type="organization",
        resource_id=claimed[:64],
        outcome="BLOCKED",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"principal_org_id": principal_org_id, "claimed_org_id": claimed[:64]},
    )
    db.commit()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="TENANT_BOUNDARY_VIOLATION: unauthorized cross-organization access blocked.",
    )
