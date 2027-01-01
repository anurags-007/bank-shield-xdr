"""Phase 4 File Integrity Monitoring (FIM) REST APIs under /api/v1/fim."""

import json
import socket
from pathlib import PureWindowsPath
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.fim import approve_fim_change_as_baseline, execute_fim_policy_scan
from app.models.fim import FimBaselineEntry, FimChangeEvent, FimPolicy
from app.siem.normalizer import sanitize_text

router = APIRouter(prefix="/fim", tags=["File Integrity Monitoring (FIM)"])


class StrictFimModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateFimPolicyRequest(StrictFimModel):
    policy_name: str = Field(min_length=3, max_length=100)
    os_target: Literal["WINDOWS", "LINUX", "ALL"] = "ALL"
    watch_paths: list[str] = Field(min_length=1, max_length=25)

    @field_validator("watch_paths")
    @classmethod
    def _chk_watch_paths(cls, paths: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in paths:
            s = raw.strip()
            if not s:
                raise ValueError("watch_paths entries must not be empty.")
            norm = s.replace("\\", "/")
            parts = PureWindowsPath(s).parts
            if ".." in parts or ".." in norm.split("/"):
                raise ValueError("Path traversal ('..') is prohibited in FIM watch_paths.")
            if norm in {"/", "//"} or (len(norm.rstrip("/")) == 2 and norm[1] == ":"):
                raise ValueError("Monitoring filesystem root directories is prohibited.")
            cleaned.append(s)
        return cleaned
    exclusions: list[str] = Field(default_factory=lambda: ["*.tmp", "*.log", "__pycache__"])
    debounce_seconds: int = Field(default=60, ge=5, le=3600)
    require_baseline_approval: bool = True


class RunFimScanRequest(StrictFimModel):
    hostname: str | None = Field(default=None, max_length=128)


@router.get("/overview")
def fim_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    policies = db.execute(select(FimPolicy).order_by(FimPolicy.created_at.desc())).scalars().all()
    baseline_total = int(db.execute(select(func.count(FimBaselineEntry.id))).scalar_one())
    approved_total = int(
        db.execute(
            select(func.count(FimBaselineEntry.id)).where(
                FimBaselineEntry.approval_status == "APPROVED"
            )
        ).scalar_one()
    )
    open_events = int(
        db.execute(
            select(func.count(FimChangeEvent.id)).where(FimChangeEvent.status == "OPEN")
        ).scalar_one()
    )
    recent_events = (
        db.execute(select(FimChangeEvent).order_by(FimChangeEvent.last_seen_at.desc()).limit(100))
        .scalars()
        .all()
    )
    return {
        "summary": {
            "policies_total": len(policies),
            "baseline_files_total": baseline_total,
            "baseline_approved": approved_total,
            "open_change_events": open_events,
        },
        "policies": [
            {
                "id": p.id,
                "policy_name": p.policy_name,
                "os_target": p.os_target,
                "watch_paths": json.loads(p.watch_paths_json or "[]"),
                "exclusions": json.loads(p.exclusions_json or "[]"),
                "debounce_seconds": p.debounce_seconds,
                "require_baseline_approval": p.require_baseline_approval,
                "is_enabled": p.is_enabled,
            }
            for p in policies
        ],
        "events": [
            {
                "id": e.id,
                "policy_id": e.policy_id,
                "hostname": e.hostname,
                "file_path": e.file_path,
                "change_type": e.change_type,
                "prev_sha256": e.prev_sha256,
                "new_sha256": e.new_sha256,
                "prev_mode": e.prev_mode,
                "new_mode": e.new_mode,
                "severity": e.severity,
                "status": e.status,
                "occurrence_count": e.occurrence_count,
                "first_seen_at": e.first_seen_at.isoformat(),
                "last_seen_at": e.last_seen_at.isoformat(),
            }
            for e in recent_events
        ],
    }


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_fim_policy(
    payload: CreateFimPolicyRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    existing = db.execute(
        select(FimPolicy).where(FimPolicy.policy_name == payload.policy_name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="FIM policy name already exists.")
    row = FimPolicy(
        policy_name=sanitize_text(payload.policy_name, 100),
        os_target=payload.os_target,
        watch_paths_json=json.dumps([sanitize_text(p, 300) for p in payload.watch_paths]),
        exclusions_json=json.dumps([sanitize_text(x, 120) for x in payload.exclusions]),
        debounce_seconds=payload.debounce_seconds,
        require_baseline_approval=payload.require_baseline_approval,
        is_enabled=True,
    )
    db.add(row)
    db.commit()
    return {"id": row.id, "policy_name": row.policy_name, "os_target": row.os_target}


@router.post("/policies/{policy_id}/scan")
def run_fim_scan(
    policy_id: str,
    payload: RunFimScanRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    pol = db.execute(select(FimPolicy).where(FimPolicy.id == policy_id)).scalar_one_or_none()
    if pol is None:
        raise HTTPException(status_code=404, detail="FIM policy not found.")
    host = sanitize_text(payload.hostname or socket.gethostname(), 128)
    corr_id = getattr(request.state, "correlation_id", "fim-scan")
    res = execute_fim_policy_scan(
        db, policy=pol, hostname=host, actor_user_id=principal.user.id, correlation_id=corr_id
    )
    db.commit()
    return res


@router.get("/baselines")
def list_fim_baselines(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(FimBaselineEntry).order_by(FimBaselineEntry.updated_at.desc()).limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": b.id,
            "policy_id": b.policy_id,
            "hostname": b.hostname,
            "file_path": b.file_path,
            "sha256_hash": b.sha256_hash,
            "file_size_bytes": b.file_size_bytes,
            "file_mode": b.file_mode,
            "owner_identity": b.owner_identity,
            "approval_status": b.approval_status,
            "baseline_version": b.baseline_version,
            "updated_at": b.updated_at.isoformat(),
        }
        for b in rows
    ]


@router.post("/events/{event_id}/approve-baseline")
def approve_fim_event_baseline(
    event_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("config:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ev = db.execute(
        select(FimChangeEvent).where(FimChangeEvent.id == event_id)
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="FIM change event not found.")
    corr_id = getattr(request.state, "correlation_id", "fim-approve")
    updated = approve_fim_change_as_baseline(
        db,
        event=ev,
        approver_user_id=principal.user.id,
        approver_email=principal.user.email,
        correlation_id=corr_id,
    )
    db.commit()
    return {
        "id": updated.id,
        "status": updated.status,
        "approved_by_user_id": updated.approved_by_user_id,
    }
