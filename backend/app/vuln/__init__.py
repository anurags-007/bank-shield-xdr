"""Phase 5 Asset Inventory, CISA KEV / OSV Feed Sync & Vulnerability Assessment Service."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.endpoint_telemetry import AssetSoftwarePackage, EndpointAgent
from app.models.vuln_management import (
    AssetProfile,
    AssetVulnerabilityFinding,
    VulnerabilityAdvisory,
)
from app.security_analytics.api_security import build_validated_external_url
from app.security_analytics.threat_intel_feeds import _PinnedPublicSyncBackend
from app.siem.normalizer import sanitize_text
from app.vuln.matcher import (
    compute_vulnerability_priority,
    is_package_vulnerable,
    map_package_source_to_ecosystem,
)

logger = get_logger("bankshield.vuln")

CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
MAX_KEV_JSON_BYTES = 12 * 1024 * 1024


def sync_asset_profiles_from_agents(db: Session) -> list[AssetProfile]:
    """Ensure every registered EndpointAgent has an up-to-date AssetProfile."""
    agents = db.execute(select(EndpointAgent)).scalars().all()
    profiles: list[AssetProfile] = []
    for ag in agents:
        prof = db.execute(
            select(AssetProfile).where(AssetProfile.hostname == ag.hostname)
        ).scalar_one_or_none()
        if prof is None:
            prof = AssetProfile(
                hostname=ag.hostname,
                agent_id=ag.agent_id,
                os_family=ag.os_family,
                os_version=ag.os_version,
                asset_criticality="HIGH" if "LEDGER" in ag.hostname.upper() else "MEDIUM",
            )
            db.add(prof)
            db.flush()
        else:
            prof.agent_id = ag.agent_id
            prof.os_family = ag.os_family
            prof.os_version = ag.os_version
        profiles.append(prof)
    db.flush()
    return profiles


def upsert_advisory(db: Session, item: dict[str, Any]) -> VulnerabilityAdvisory:
    cve_id = sanitize_text(str(item["cve_id"]).upper(), 32)
    row = db.execute(
        select(VulnerabilityAdvisory).where(VulnerabilityAdvisory.cve_id == cve_id)
    ).scalar_one_or_none()
    if row is None:
        row = VulnerabilityAdvisory(
            cve_id=cve_id,
            cwe_id=sanitize_text(str(item.get("cwe_id") or "CWE-UNKNOWN"), 32),
            ecosystem=sanitize_text(str(item.get("ecosystem") or "ANY").upper(), 24),
            package_name=sanitize_text(str(item["package_name"]), 160),
            vendor_name=sanitize_text(str(item.get("vendor_name") or ""), 120),
            affected_version_gte=item.get("affected_version_gte"),
            affected_version_lt=item.get("affected_version_lt"),
            fixed_version=item.get("fixed_version"),
            cvss_score=float(item.get("cvss_score") or 0.0),
            cvss_vector=sanitize_text(str(item.get("cvss_vector") or ""), 120),
            epss_score=float(item.get("epss_score") or 0.0),
            is_kev=bool(item.get("is_kev", False)),
            kev_date_added=item.get("kev_date_added"),
            source_feed=sanitize_text(str(item.get("source_feed") or "LOCAL_VERIFIED"), 48),
            summary=sanitize_text(str(item.get("summary") or cve_id), 1000),
            remediation=sanitize_text(
                str(item.get("remediation") or "Apply vendor security patch."), 1000
            ),
            patch_available=bool(item.get("patch_available", True)),
        )
        db.add(row)
        db.flush()
    else:
        for k in (
            "cwe_id",
            "ecosystem",
            "package_name",
            "vendor_name",
            "affected_version_gte",
            "affected_version_lt",
            "fixed_version",
            "kev_date_added",
            "summary",
            "remediation",
        ):
            if item.get(k) is not None:
                setattr(row, k, item[k])
        if item.get("cvss_score") is not None:
            row.cvss_score = float(item["cvss_score"])
        if item.get("epss_score") is not None:
            row.epss_score = float(item["epss_score"])
        if item.get("is_kev") is not None:
            row.is_kev = bool(item["is_kev"])
        if item.get("source_feed"):
            row.source_feed = sanitize_text(str(item["source_feed"]), 48)
    return row


def run_vulnerability_assessment(
    db: Session, *, hostname: str | None = None
) -> dict[str, Any]:
    """Match installed host software against VulnerabilityAdvisory with strict version checks."""
    sync_asset_profiles_from_agents(db)
    prof_stmt = select(AssetProfile)
    if hostname:
        prof_stmt = prof_stmt.where(AssetProfile.hostname == hostname)
    profiles = {p.hostname: p for p in db.execute(prof_stmt).scalars().all()}

    agent_stmt = select(EndpointAgent)
    if hostname:
        agent_stmt = agent_stmt.where(EndpointAgent.hostname == hostname)
    agents = {a.agent_id: a for a in db.execute(agent_stmt).scalars().all()}

    sw_stmt = select(AssetSoftwarePackage)
    if hostname:
        agent_ids = [aid for aid, ag in agents.items() if ag.hostname == hostname]
        if agent_ids:
            sw_stmt = sw_stmt.where(AssetSoftwarePackage.agent_id.in_(agent_ids))
        else:
            return {"assets_scanned": 0, "packages_checked": 0, "findings_created_or_updated": 0}
    packages = db.execute(sw_stmt).scalars().all()
    advisories = db.execute(select(VulnerabilityAdvisory)).scalars().all()

    matched_count = 0
    for pkg in packages:
        ag = agents.get(pkg.agent_id)
        if ag is None:
            continue
        host = ag.hostname
        prof = profiles.get(host)
        crit = prof.asset_criticality if prof else "MEDIUM"
        inst_eco = map_package_source_to_ecosystem(pkg.package_source, ag.os_family)

        for adv in advisories:
            if not is_package_vulnerable(
                installed_name=pkg.package_name,
                installed_version=pkg.version,
                installed_ecosystem=inst_eco,
                advisory_package=adv.package_name,
                advisory_ecosystem=adv.ecosystem,
                affected_gte=adv.affected_version_gte,
                affected_lt=adv.affected_version_lt,
                fixed_version=adv.fixed_version,
            ):
                continue

            prio = compute_vulnerability_priority(
                cvss_score=adv.cvss_score,
                epss_score=adv.epss_score,
                is_kev=adv.is_kev,
                asset_criticality=crit,
            )
            existing = db.execute(
                select(AssetVulnerabilityFinding).where(
                    AssetVulnerabilityFinding.hostname == host,
                    AssetVulnerabilityFinding.cve_id == adv.cve_id,
                    AssetVulnerabilityFinding.package_name == pkg.package_name,
                    AssetVulnerabilityFinding.installed_version == pkg.version,
                )
            ).scalar_one_or_none()
            if existing is None:
                db.add(
                    AssetVulnerabilityFinding(
                        hostname=host,
                        agent_id=ag.agent_id,
                        advisory_id=adv.id,
                        cve_id=adv.cve_id,
                        package_name=pkg.package_name,
                        installed_version=pkg.version,
                        fixed_version=adv.fixed_version,
                        asset_criticality=crit,
                        priority_score=prio,
                        lifecycle_status="OPEN",
                        remediation_note=adv.remediation,
                    )
                )
            else:
                existing.asset_criticality = crit
                existing.priority_score = prio
                existing.fixed_version = adv.fixed_version
            matched_count += 1

    db.flush()
    return {
        "assets_scanned": len(profiles),
        "packages_checked": len(packages),
        "advisories_checked": len(advisories),
        "findings_created_or_updated": matched_count,
    }


def generate_asset_cyclonedx_sbom(db: Session, *, hostname: str) -> dict[str, Any]:
    """Generate CycloneDX 1.5 component SBOM for a specific asset from observed software."""
    prof = db.execute(
        select(AssetProfile).where(AssetProfile.hostname == hostname)
    ).scalar_one_or_none()
    agents = db.execute(
        select(EndpointAgent).where(EndpointAgent.hostname == hostname)
    ).scalars().all()
    agent_ids = [a.agent_id for a in agents]
    sw_rows = (
        db.execute(
            select(AssetSoftwarePackage).where(AssetSoftwarePackage.agent_id.in_(agent_ids))
        )
        .scalars()
        .all()
        if agent_ids
        else []
    )
    components = [
        {
            "type": "application" if s.package_source == "windows_registry" else "library",
            "name": s.package_name,
            "version": s.version,
            "publisher": s.publisher or "UNKNOWN",
            "purl": f"pkg:{s.package_source}/{s.package_name}@{s.version}",
        }
        for s in sw_rows
    ]
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utc_now().isoformat(),
            "component": {"type": "device", "name": hostname},
        },
        "components": components,
    }
    sha = hashlib.sha256(json.dumps(doc, sort_keys=True).encode("utf-8")).hexdigest()
    if prof is not None:
        prof.sbom_sha256 = sha
        prof.sbom_components_count = len(components)
        db.flush()
    return {"sbom_sha256": sha, "component_count": len(components), "sbom": doc}


def sync_live_cisa_kev_feed(db: Session, *, max_entries: int = 100) -> dict[str, Any]:
    """Fetch CISA Known Exploited Vulnerabilities JSON via SSRF-pinned HTTPS and ingest records."""
    settings = get_settings()
    ok, reason, safe_url = build_validated_external_url(
        CISA_KEV_FEED_URL,
        allowed_hosts=settings.allowed_external_feed_hosts_set,
        require_https=True,
        allowed_ports={443},
    )
    if not ok or safe_url is None:
        return {"status": "BLOCKED_SSRF_GUARD", "error": reason, "imported": 0}

    transport = httpx.HTTPTransport(verify=True, retries=0)
    transport._pool._network_backend = _PinnedPublicSyncBackend()
    try:
        with httpx.Client(
            transport=transport, timeout=8.0, follow_redirects=False, trust_env=False
        ) as cli:
            with cli.stream("GET", CISA_KEV_FEED_URL) as resp:
                if resp.status_code != 200:
                    return {"status": f"HTTP_{resp.status_code}", "imported": 0}
                chunks: list[bytes] = []
                total = 0
                for ch in resp.iter_bytes():
                    total += len(ch)
                    if total > MAX_KEV_JSON_BYTES:
                        return {"status": "BLOCKED_OVERSIZED_RESPONSE", "imported": 0}
                    chunks.append(ch)
                payload = json.loads(b"".join(chunks).decode("utf-8"))
    except Exception as exc:
        logger.warning("cisa_kev_sync_unavailable", error=sanitize_exception_message(exc))
        return {"status": "FEED_UNAVAILABLE", "error": type(exc).__name__, "imported": 0}

    vulns = payload.get("vulnerabilities") or []
    imported = 0
    for v in vulns[:max_entries]:
        cve_id = str(v.get("cveID") or "").strip().upper()
        prod = str(v.get("product") or "").strip()
        if not cve_id or not prod:
            continue
        cwe_list = v.get("cwes") or []
        cwe_id = str(cwe_list[0]) if cwe_list else "CWE-UNKNOWN"
        upsert_advisory(
            db,
            {
                "cve_id": cve_id,
                "cwe_id": cwe_id,
                "ecosystem": "ANY",
                "package_name": prod.lower(),
                "vendor_name": str(v.get("vendorProject") or ""),
                "cvss_score": 8.5,
                "epss_score": 0.70,
                "is_kev": True,
                "kev_date_added": str(v.get("dateAdded") or ""),
                "source_feed": "CISA_KEV",
                "summary": str(v.get("shortDescription") or v.get("vulnerabilityName") or cve_id),
                "remediation": str(
                    v.get("requiredAction") or "Apply vendor updates per CISA BOD 22-01."
                ),
            },
        )
        imported += 1
    db.flush()
    return {
        "status": "LIVE_SYNCED",
        "catalog_version": payload.get("catalogVersion"),
        "imported": imported,
    }


def update_finding_lifecycle(
    db: Session,
    *,
    finding: AssetVulnerabilityFinding,
    new_status: str,
    note: str,
    actor_user_id: str,
    actor_email: str,
    correlation_id: str,
) -> AssetVulnerabilityFinding:
    finding.lifecycle_status = new_status
    finding.remediation_note = sanitize_text(note, 1000)
    finding.status_updated_by = actor_user_id
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="VULNERABILITY_LIFECYCLE_UPDATED",
        resource_type="asset_vulnerability_finding",
        resource_id=finding.id,
        outcome="SUCCESS",
        correlation_id=correlation_id,
        details={"cve_id": finding.cve_id, "hostname": finding.hostname, "status": new_status},
    )
    db.flush()
    return finding
