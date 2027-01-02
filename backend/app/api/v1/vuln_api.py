"""Phase 5 Asset Inventory, Advisories, SBOMs & Vulnerability Lifecycle REST APIs."""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.tenant import resolve_effective_org_id
from app.models.endpoint_telemetry import AssetSoftwarePackage
from app.models.vuln_management import (
    AssetProfile,
    AssetVulnerabilityFinding,
    VulnerabilityAdvisory,
)
from app.vuln import (
    generate_asset_cyclonedx_sbom,
    run_vulnerability_assessment,
    sync_asset_profiles_from_agents,
    sync_live_cisa_kev_feed,
    update_finding_lifecycle,
    upsert_advisory,
)
from app.vuln.matcher import compute_vulnerability_priority

router = APIRouter(prefix="/assets-vuln", tags=["Asset & Vulnerability Management"])


class StrictVulnModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssetCriticalityUpdateRequest(StrictVulnModel):
    asset_criticality: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    exposure_tier: Literal["INTERNAL", "DMZ", "INTERNET_FACING"] = "INTERNAL"
    business_unit: str = Field(default="CORE_BANKING", min_length=2, max_length=80)
    owner: str = Field(default="SOC_PLATFORM_TEAM", min_length=2, max_length=120)


class IngestAdvisoryItem(StrictVulnModel):
    cve_id: str = Field(min_length=6, max_length=32)
    cwe_id: str = Field(default="CWE-UNKNOWN", max_length=32)
    ecosystem: Literal["WINDOWS", "LINUX", "PYPI", "NPM", "ANY"] = "ANY"
    package_name: str = Field(min_length=1, max_length=160)
    vendor_name: str = Field(default="", max_length=120)
    affected_version_gte: str | None = Field(default=None, max_length=64)
    affected_version_lt: str | None = Field(default=None, max_length=64)
    fixed_version: str | None = Field(default=None, max_length=64)
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)
    epss_score: float = Field(default=0.0, ge=0.0, le=1.0)
    is_kev: bool = False
    summary: str = Field(default="", max_length=1000)
    remediation: str = Field(default="Apply vendor patch.", max_length=1000)


class IngestAdvisoriesRequest(StrictVulnModel):
    advisories: list[IngestAdvisoryItem] = Field(min_length=1, max_length=200)


class ScanVulnRequest(StrictVulnModel):
    hostname: str | None = Field(default=None, max_length=128)


class UpdateLifecycleRequest(StrictVulnModel):
    lifecycle_status: Literal[
        "OPEN", "IN_REMEDIATION", "PATCHED", "RISK_ACCEPTED", "FALSE_POSITIVE"
    ]
    remediation_note: str = Field(min_length=3, max_length=1000)


@router.get("/overview")
def assets_vuln_overview(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    sync_asset_profiles_from_agents(db)
    db.commit()

    assets = (
        db.execute(
            select(AssetProfile)
            .where(AssetProfile.org_id == org_id)
            .order_by(AssetProfile.hostname.asc())
        )
        .scalars()
        .all()
    )
    advisories = (
        db.execute(
            select(VulnerabilityAdvisory)
            .order_by(VulnerabilityAdvisory.cvss_score.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    findings = (
        db.execute(
            select(AssetVulnerabilityFinding)
            .order_by(AssetVulnerabilityFinding.priority_score.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    open_kev = int(
        db.execute(
            select(func.count(AssetVulnerabilityFinding.id))
            .join(
                VulnerabilityAdvisory,
                AssetVulnerabilityFinding.advisory_id == VulnerabilityAdvisory.id,
            )
            .where(
                AssetVulnerabilityFinding.lifecycle_status == "OPEN",
                VulnerabilityAdvisory.is_kev.is_(True),
            )
        ).scalar_one()
    )
    return {
        "summary": {
            "assets_total": len(assets),
            "advisories_total": len(advisories),
            "findings_total": len(findings),
            "open_kev_findings": open_kev,
        },
        "assets": [
            {
                "hostname": a.hostname,
                "agent_id": a.agent_id,
                "os_family": a.os_family,
                "os_version": a.os_version,
                "asset_criticality": a.asset_criticality,
                "exposure_tier": a.exposure_tier,
                "business_unit": a.business_unit,
                "owner": a.owner,
                "sbom_sha256": a.sbom_sha256,
                "sbom_components_count": a.sbom_components_count,
                "software_count": int(
                    db.execute(
                        select(func.count(AssetSoftwarePackage.id)).where(
                            AssetSoftwarePackage.agent_id == (a.agent_id or "")
                        )
                    ).scalar_one()
                ),
            }
            for a in assets
        ],
        "advisories": [
            {
                "id": v.id,
                "cve_id": v.cve_id,
                "cwe_id": v.cwe_id,
                "ecosystem": v.ecosystem,
                "package_name": v.package_name,
                "affected_version_gte": v.affected_version_gte,
                "affected_version_lt": v.affected_version_lt,
                "fixed_version": v.fixed_version,
                "cvss_score": v.cvss_score,
                "epss_score": v.epss_score,
                "is_kev": v.is_kev,
                "source_feed": v.source_feed,
                "summary": v.summary,
                "remediation": v.remediation,
            }
            for v in advisories
        ],
        "findings": [
            {
                "id": f.id,
                "hostname": f.hostname,
                "cve_id": f.cve_id,
                "package_name": f.package_name,
                "installed_version": f.installed_version,
                "fixed_version": f.fixed_version,
                "asset_criticality": f.asset_criticality,
                "priority_score": f.priority_score,
                "lifecycle_status": f.lifecycle_status,
                "remediation_note": f.remediation_note,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in findings
        ],
    }


@router.put("/assets/{hostname}/criticality")
def update_asset_criticality(
    hostname: str,
    payload: AssetCriticalityUpdateRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    sync_asset_profiles_from_agents(db)
    prof = db.execute(
        select(AssetProfile).where(AssetProfile.hostname == hostname)
    ).scalar_one_or_none()
    if prof is None:
        raise HTTPException(status_code=404, detail="Asset hostname not found.")
    prof.asset_criticality = payload.asset_criticality
    prof.exposure_tier = payload.exposure_tier
    prof.business_unit = payload.business_unit
    prof.owner = payload.owner

    # Recalculate priorities on existing findings
    rows = (
        db.execute(
            select(AssetVulnerabilityFinding).where(AssetVulnerabilityFinding.hostname == hostname)
        )
        .scalars()
        .all()
    )
    for f in rows:
        adv = db.execute(
            select(VulnerabilityAdvisory).where(VulnerabilityAdvisory.id == f.advisory_id)
        ).scalar_one_or_none()
        f.asset_criticality = payload.asset_criticality
        if adv is not None:
            f.priority_score = compute_vulnerability_priority(
                cvss_score=adv.cvss_score,
                epss_score=adv.epss_score,
                is_kev=adv.is_kev,
                asset_criticality=payload.asset_criticality,
            )
    db.commit()
    return {"hostname": prof.hostname, "asset_criticality": prof.asset_criticality}


@router.get("/assets/{hostname}/sbom")
def get_asset_sbom(
    hostname: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    res = generate_asset_cyclonedx_sbom(db, hostname=hostname)
    db.commit()
    return res


@router.post("/advisories/ingest", status_code=status.HTTP_201_CREATED)
def ingest_advisories(
    payload: IngestAdvisoriesRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    count = 0
    for item in payload.advisories:
        upsert_advisory(db, item.model_dump())
        count += 1
    db.commit()
    return {"upserted": count}


@router.post("/advisories/sync-kev")
def sync_cisa_kev(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_intel:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
    max_entries: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    res = sync_live_cisa_kev_feed(db, max_entries=max_entries)
    db.commit()
    return res


@router.post("/scan")
def scan_asset_vulnerabilities(
    payload: ScanVulnRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    res = run_vulnerability_assessment(db, hostname=payload.hostname)
    db.commit()
    return res


@router.patch("/findings/{finding_id}/lifecycle")
def patch_finding_lifecycle(
    finding_id: str,
    payload: UpdateLifecycleRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("risk:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    row = db.execute(
        select(AssetVulnerabilityFinding).where(AssetVulnerabilityFinding.id == finding_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Vulnerability finding not found.")
    corr_id = getattr(request.state, "correlation_id", "vuln-lifecycle")
    updated = update_finding_lifecycle(
        db,
        finding=row,
        new_status=payload.lifecycle_status,
        note=payload.remediation_note,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        correlation_id=corr_id,
    )
    db.commit()
    return {"id": updated.id, "lifecycle_status": updated.lifecycle_status}
