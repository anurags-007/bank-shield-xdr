"""Phase 8 Digital Forensics Vault, Custody, Safe Static Analysis, Exports & Reports APIs."""

import base64
import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.tenant import resolve_effective_org_id
from app.forensics.reports_and_export import (
    build_evidence_export_package,
    generate_incident_report,
)
from app.forensics.vault_engine import (
    collect_fixture_adapter_evidence,
    dispose_evidence_checked,
    place_legal_hold,
    register_forensic_evidence,
    resolve_safe_vault_path,
    verify_evidence_integrity,
)
from app.models.soar_forensics import (
    EvidenceAccessLog,
    EvidenceCustodyRecord,
    EvidenceExportPackage,
    ForensicEvidence,
    Incident,
    IncidentReport,
)

router = APIRouter(tags=["Phase 8 Digital Forensics & Reporting"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterEvidenceRequest(StrictModel):
    incident_id: str | None = None
    evidence_type: str = Field(default="SECURITY_LOG_BUNDLE", max_length=48)
    original_source: str = Field(default="BANK_SHIELD_SIEM", max_length=120)
    collection_method: str = Field(default="API_SYNTHETIC_INGEST", max_length=48)
    file_name: str = Field(min_length=3, max_length=180)
    media_type: str = Field(default="application/json", max_length=80)
    classification: str = Field(default="RESTRICTED_SOC", max_length=32)
    content_text: str | None = None
    content_base64: str | None = None


class LegalHoldRequest(StrictModel):
    reason: str = Field(min_length=3, max_length=255)


class CollectAdapterRequest(StrictModel):
    incident_id: str
    adapter_name: str = Field(min_length=3, max_length=48)


class ExportPackageRequest(StrictModel):
    incident_id: str


class GenerateReportRequest(StrictModel):
    incident_id: str
    report_type: str = Field(default="TECHNICAL_INCIDENT", max_length=48)
    report_format: str = Field(default="PDF", max_length=16)


@router.get("/forensics/evidence")
def list_forensic_evidence(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:read"))],
    db: Annotated[Session, Depends(get_db)],
    incident_id: str | None = Query(default=None),
    limit: int = Query(default=60, ge=1, le=200),
) -> list[dict]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = (
        select(ForensicEvidence)
        .where(ForensicEvidence.org_id == org_id)
        .order_by(ForensicEvidence.acquired_at.desc())
    )
    if incident_id:
        stmt = stmt.where(ForensicEvidence.incident_id == incident_id)
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [
        {
            "id": e.id,
            "evidence_code": e.evidence_code,
            "incident_id": e.incident_id,
            "evidence_type": e.evidence_type,
            "file_name": e.file_name,
            "file_size_bytes": e.file_size_bytes,
            "sha256_hash": e.sha256_hash,
            "integrity_status": e.integrity_status,
            "legal_hold": e.legal_hold,
            "classification": e.classification,
            "static_analysis": json.loads(e.static_analysis_json),
            "acquired_at": e.acquired_at.isoformat(),
        }
        for e in rows
    ]


@router.post("/forensics/evidence", status_code=status.HTTP_201_CREATED)
def register_evidence_endpoint(
    payload: RegisterEvidenceRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:collect"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    if payload.content_base64 is not None:
        try:
            raw = base64.b64decode(payload.content_base64, validate=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid base64 payload.") from exc
    elif payload.content_text is not None:
        raw = payload.content_text.encode("utf-8")
    else:
        raise HTTPException(
            status_code=400, detail="Either content_text or content_base64 required."
        )

    try:
        ev = register_forensic_evidence(
            db,
            raw_bytes=raw,
            file_name=payload.file_name,
            evidence_type=payload.evidence_type,
            original_source=payload.original_source,
            collection_method=payload.collection_method,
            collector_user_id=principal.user.id,
            collector_identity=principal.user.email,
            incident_id=payload.incident_id,
            media_type=payload.media_type,
            classification=payload.classification,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ev.org_id = org_id
    db.commit()
    return {
        "id": ev.id,
        "evidence_code": ev.evidence_code,
        "sha256_hash": ev.sha256_hash,
        "integrity_status": ev.integrity_status,
        "static_analysis": json.loads(ev.static_analysis_json),
    }


@router.get("/forensics/evidence/{evidence_id}")
def get_evidence_detail(
    evidence_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    ev = db.get(ForensicEvidence, evidence_id)
    if ev is None or ev.org_id != org_id:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    return {
        "id": ev.id,
        "evidence_code": ev.evidence_code,
        "incident_id": ev.incident_id,
        "evidence_type": ev.evidence_type,
        "original_source": ev.original_source,
        "file_name": ev.file_name,
        "sha256_hash": ev.sha256_hash,
        "sha1_legacy": ev.sha1_legacy,
        "md5_legacy": ev.md5_legacy,
        "integrity_status": ev.integrity_status,
        "legal_hold": ev.legal_hold,
        "retention_days": ev.retention_days,
        "static_analysis": json.loads(ev.static_analysis_json),
    }


@router.get("/forensics/evidence/{evidence_id}/custody")
def get_evidence_custody(
    evidence_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(EvidenceCustodyRecord)
            .where(EvidenceCustodyRecord.evidence_id == evidence_id)
            .order_by(EvidenceCustodyRecord.sequence_no.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "sequence_no": r.sequence_no,
            "action": r.action,
            "actor_identity": r.actor_identity,
            "reason": r.reason,
            "prev_record_hash": r.prev_record_hash,
            "current_record_hash": r.current_record_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/forensics/evidence/{evidence_id}/verify")
def verify_evidence_endpoint(
    evidence_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:verify"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        out = verify_evidence_integrity(
            db,
            evidence_id=evidence_id,
            actor_user_id=principal.user.id,
            actor_identity=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return out


@router.get("/forensics/evidence/{evidence_id}/download")
def download_evidence_safe(
    evidence_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    ev = db.get(ForensicEvidence, evidence_id)
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    from app.forensics.vault_engine import read_evidence_plaintext_bytes

    content = read_evidence_plaintext_bytes(db, ev)
    if content is None:
        raise HTTPException(status_code=404, detail="Underlying evidence blob missing.")
    db.add(
        EvidenceAccessLog(
            evidence_id=ev.id,
            actor_user_id=principal.user.id,
            access_type="DOWNLOAD",
            outcome="SUCCESS",
        )
    )
    db.commit()
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{ev.evidence_code}.bin"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/forensics/evidence/{evidence_id}/legal-hold")
def set_evidence_legal_hold(
    evidence_id: str,
    payload: LegalHoldRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("forensics:retention_admin"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        hold = place_legal_hold(
            db,
            evidence_id=evidence_id,
            hold_reason=payload.reason,
            actor_user_id=principal.user.id,
            actor_identity=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": hold.id, "legal_hold": True}


@router.post("/forensics/evidence/{evidence_id}/dispose")
def dispose_evidence_endpoint(
    evidence_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("forensics:retention_admin"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        dispose_evidence_checked(db, evidence_id=evidence_id, actor_user_id=principal.user.id)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "DISPOSAL_ELIGIBLE"}


@router.post("/forensics/adapters/collect", status_code=status.HTTP_201_CREATED)
def collect_from_fixture_adapter(
    payload: CollectAdapterRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:collect"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    if payload.incident_id:
        inc = db.get(Incident, payload.incident_id)
        if inc is None or inc.org_id != org_id:
            raise HTTPException(status_code=404, detail="Incident not found.")
    try:
        ev = collect_fixture_adapter_evidence(
            db,
            adapter_name=payload.adapter_name,
            incident_id=payload.incident_id,
            actor_user_id=principal.user.id,
            actor_identity=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ev.org_id = org_id
    db.commit()
    return {"id": ev.id, "evidence_code": ev.evidence_code, "sha256_hash": ev.sha256_hash}


@router.post("/forensics/exports", status_code=status.HTTP_201_CREATED)
def create_export_package(
    payload: ExportPackageRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:export"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pkg = build_evidence_export_package(
            db,
            incident_id=payload.incident_id,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
        )
    except PermissionError as exc:
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {
        "id": pkg.id,
        "package_code": pkg.package_code,
        "package_sha256": pkg.package_sha256,
        "evidence_count": pkg.evidence_count,
        "file_size_bytes": pkg.file_size_bytes,
    }


@router.get("/forensics/exports/{package_id}")
def get_export_package_meta(
    package_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:export"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pkg = db.get(EvidenceExportPackage, package_id)
    if pkg is None:
        raise HTTPException(status_code=404, detail="Export package not found.")
    return {
        "id": pkg.id,
        "package_code": pkg.package_code,
        "package_sha256": pkg.package_sha256,
        "evidence_count": pkg.evidence_count,
        "manifest": json.loads(pkg.manifest_json),
    }


@router.get("/forensics/exports/{package_id}/download")
def download_export_package(
    package_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:export"))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    pkg = db.get(EvidenceExportPackage, package_id)
    if pkg is None:
        raise HTTPException(status_code=404, detail="Export package not found.")
    path = resolve_safe_vault_path(pkg.storage_key)
    return Response(
        content=path.read_bytes(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{pkg.package_code}.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---- Incident Reports Endpoints ----


@router.get("/reports")
def list_incident_reports(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(select(IncidentReport).order_by(IncidentReport.created_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "report_code": r.report_code,
            "incident_id": r.incident_id,
            "report_type": r.report_type,
            "report_format": r.report_format,
            "report_sha256": r.report_sha256,
            "redaction_applied": r.redaction_applied,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
def generate_report_endpoint(
    payload: GenerateReportRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("report:generate"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    inc = db.get(Incident, payload.incident_id)
    if inc is None or inc.org_id != org_id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    try:
        rpt = generate_incident_report(
            db,
            incident_id=payload.incident_id,
            report_type=payload.report_type,
            report_format=payload.report_format,
            author_user_id=principal.user.id,
            author_email=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {
        "id": rpt.id,
        "report_code": rpt.report_code,
        "report_format": rpt.report_format,
        "report_sha256": rpt.report_sha256,
    }


@router.get("/reports/{report_id}")
def get_report_meta(
    report_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rpt = db.get(IncidentReport, report_id)
    if rpt is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return {
        "id": rpt.id,
        "report_code": rpt.report_code,
        "incident_id": rpt.incident_id,
        "report_type": rpt.report_type,
        "report_format": rpt.report_format,
        "report_sha256": rpt.report_sha256,
        "redaction_applied": rpt.redaction_applied,
        "created_at": rpt.created_at.isoformat(),
    }


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("report:export"))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    rpt = db.get(IncidentReport, report_id)
    if rpt is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = resolve_safe_vault_path(rpt.storage_key)
    mime_map = {
        "PDF": "application/pdf",
        "JSON": "application/json",
        "CSV": "text/csv",
        "HTML": "text/html",
    }
    return Response(
        content=path.read_bytes(),
        media_type=mime_map.get(rpt.report_format, "application/octet-stream"),
        headers={
            "Content-Disposition": (
                f'attachment; filename="{rpt.report_code}.{rpt.report_format.lower()}"'
            ),
            "X-Content-Type-Options": "nosniff",
        },
    )
