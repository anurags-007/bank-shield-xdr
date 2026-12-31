"""Phase 6 Open Threat Intelligence Platform (STIX 2.1 / TAXII / MISP / URLhaus / Feodo)."""

import ipaddress
import socket
from datetime import timedelta
from typing import Any
from urllib.parse import urljoin, urlparse

import httpcore
import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.security_analytics import (
    NetworkFlow,
    ThreatIndicatorMatch,
    ThreatIntelligenceSource,
)
from app.models.siem import ThreatIndicator
from app.models.telemetry import SecurityEvent
from app.security_analytics.api_security import (
    _is_non_public_ip,
    build_validated_external_url,
)

logger = get_logger("bankshield.threat_intel")

OPEN_TI_SOURCES: list[tuple[str, str, str, str]] = [
    (
        "LOCAL_SYNTHETIC_TI",
        "BANK-SHIELD Local Synthetic TI Cache",
        "JSON",
        "Internal TEST-NET & .invalid synthetic indicators (zero external leaks)",
    ),
    (
        "STIX_2_1",
        "STIX 2.1 Bundle Importer",
        "STIX_2_1",
        "OASIS STIX 2.1 open standard (Apache-2.0 / BSD tooling)",
    ),
    (
        "TAXII_2_1",
        "TAXII 2.1 Feed Adapter",
        "TAXII_2_1",
        "OASIS TAXII 2.1 optional pull adapter (offline/live configurable)",
    ),
    (
        "MISP",
        "MISP Threat Sharing Adapter",
        "MISP_JSON",
        "MISP Open Source (AGPLv3) optional local/enterprise integration",
    ),
    (
        "URLHAUS",
        "Abuse.ch URLhaus Fixture & Feed",
        "CSV_URL",
        "Abuse.ch CC0 1.0 open feed (rate-limit & local cache compliant)",
    ),
    (
        "MALWAREBAZAAR",
        "Abuse.ch MalwareBazaar Hash Metadata",
        "HASH_JSON",
        "Abuse.ch CC0 1.0 file-hash metadata feed (fixture + cache)",
    ),
    (
        "FEODO_TRACKER",
        "Abuse.ch Feodo Tracker Botnet C2 Blocklist",
        "IP_JSON",
        "Abuse.ch CC0 1.0 botnet C2 IP feed (fixture + optional live)",
    ),
]


def ensure_default_ti_sources_and_indicators(db: Session) -> dict[str, int]:
    now = utc_now()
    src_created = 0
    for code, name, fmt, lic in OPEN_TI_SOURCES:
        row = db.execute(
            select(ThreatIntelligenceSource).where(ThreatIntelligenceSource.source_code == code)
        ).scalar_one_or_none()
        if row is None:
            is_local = code in {"LOCAL_SYNTHETIC_TI", "STIX_2_1"}
            db.add(
                ThreatIntelligenceSource(
                    source_code=code,
                    name=name,
                    feed_format=fmt,
                    license_note=lic,
                    adapter_status="ACTIVE_LOCAL" if is_local else "LIVE_UNAVAILABLE",
                    fixture_verified=True,
                    last_error=None
                    if is_local
                    else "External feed offline in lightweight sandbox; fixture cache active.",
                )
            )
            src_created += 1

    # Add synthetic IPv6, SHA1, MD5, URL, CVE indicators alongside Phase 3 indicators
    ext_indicators = [
        ("IPV6", "2001:db8:dead:beef::66", "IPV6_BOTNET_SIM", 86, "FEODO_TRACKER", 180),
        (
            "SHA1",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "DROPPER_SHA1_FIXTURE",
            82,
            "MALWAREBAZAAR",
            180,
        ),
        ("MD5", "44d88612fea8a8f36de82e1278abb02f", "EICAR_MD5_FIXTURE", 98, "MALWAREBAZAAR", 365),
        ("URL", "http://phish-upi.sim.invalid/verify-kyc", "UPI_PHISHING_SIM", 94, "URLHAUS", 180),
        ("CVE", "CVE-2024-3094-SIM", "KEV_SUPPLY_CHAIN_SIM", 99, "LOCAL_SYNTHETIC_TI", 365),
    ]
    ind_created = 0
    for itype, ival, tag, conf, src, days in ext_indicators:
        ex = db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == itype,
                ThreatIndicator.indicator_value == ival,
            )
        ).scalar_one_or_none()
        if ex is None:
            db.add(
                ThreatIndicator(
                    indicator_type=itype,
                    indicator_value=ival,
                    threat_tag=tag,
                    confidence=conf,
                    source=src,
                    is_active=True,
                    first_seen_at=now,
                    last_seen_at=now,
                    expires_at=now + timedelta(days=days),
                )
            )
            ind_created += 1

    db.flush()
    for src_row in db.execute(select(ThreatIntelligenceSource)).scalars().all():
        src_row.indicator_count = int(
            db.execute(
                select(func.count())
                .select_from(ThreatIndicator)
                .where(
                    ThreatIndicator.source == src_row.source_code,
                    ThreatIndicator.is_active.is_(True),
                )
            ).scalar_one()
        )
    db.flush()
    return {"sources_created": src_created, "indicators_created": ind_created}


def import_stix21_bundle(
    db: Session,
    *,
    bundle: dict[str, Any],
    source_code: str = "STIX_2_1",
) -> dict[str, Any]:
    """Parse a STIX 2.1 indicator bundle into local ThreatIndicator cache (never leaks PII)."""
    objs = bundle.get("objects") or []
    imported = 0
    now = utc_now()
    for obj in objs:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pat = str(obj.get("pattern") or "")
        ind_type: str | None = None
        ind_val: str | None = None
        for prefix, mapped in (
            ("ipv4-addr:value", "IP"),
            ("ipv6-addr:value", "IPV6"),
            ("domain-name:value", "DOMAIN"),
            ("url:value", "URL"),
            ("file:hashes.'SHA-256'", "SHA256"),
        ):
            if prefix in pat and "'" in pat:
                # Extract quoted literal from pattern safely
                seg = pat.split(prefix, 1)[1]
                parts = seg.split("'")
                if len(parts) >= 2:
                    ind_type = mapped
                    ind_val = parts[1].strip()
                    break
        if not ind_type or not ind_val:
            continue
        existing = db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == ind_type,
                ThreatIndicator.indicator_value == ind_val,
            )
        ).scalar_one_or_none()
        conf = int(obj.get("confidence") or 85)
        tag = str(obj.get("name") or "STIX_INDICATOR").upper()[:64]
        if existing is None:
            db.add(
                ThreatIndicator(
                    indicator_type=ind_type,
                    indicator_value=ind_val[:255],
                    threat_tag=tag,
                    confidence=max(1, min(100, conf)),
                    source=source_code,
                    is_active=True,
                    first_seen_at=now,
                    last_seen_at=now,
                    expires_at=now + timedelta(days=180),
                )
            )
            imported += 1
        else:
            existing.last_seen_at = now
            existing.is_active = True
            existing.confidence = max(existing.confidence, conf)
    db.flush()
    return {"imported_indicators": imported, "source": source_code}


MAX_EXTERNAL_FEED_BYTES = 2 * 1024 * 1024  # 2 MB cap against oversized responses


class _PinnedPublicSyncBackend(httpcore.SyncBackend):
    """Socket-level DNS pinning backend preventing TOCTOU DNS rebinding before TCP connect."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        clean_host = host.strip("[]").split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            if _is_non_public_ip(ip_obj):
                raise ValueError(f"Blocked connect_tcp to non-public IP '{clean_host}' (SSRF).")
            pinned_ip = clean_host
        except ValueError as exc:
            if "Blocked connect_tcp" in str(exc):
                raise
            infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
            if not infos:
                raise OSError(f"No DNS results for '{clean_host}'") from exc
            pinned_ip = ""
            for info in infos:
                addr = str(info[4][0]).split("%", 1)[0]
                if _is_non_public_ip(ipaddress.ip_address(addr)):
                    raise ValueError(
                        f"Blocked DNS rebinding of '{clean_host}' to non-public IP '{addr}'."
                    ) from exc
                if not pinned_ip:
                    pinned_ip = addr
        return super().connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


def fetch_optional_feed_with_ssrf_guard(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    max_bytes: int = MAX_EXTERNAL_FEED_BYTES,
) -> dict[str, Any]:
    """External TI feed probe enforcing host allowlist, DNS pinning, SSRF checks & size caps."""
    settings = get_settings()
    effective_allowlist = (
        allowed_hosts if allowed_hosts is not None else settings.allowed_external_feed_hosts_set
    )
    current_url = url
    transport = httpx.HTTPTransport(verify=True, retries=0)
    transport._pool._network_backend = _PinnedPublicSyncBackend()
    try:
        with httpx.Client(
            transport=transport, timeout=3.0, follow_redirects=False, trust_env=False
        ) as client:
            for _hop in range(3):
                ok, reason, safe_target = build_validated_external_url(
                    current_url,
                    allowed_hosts=effective_allowlist,
                    require_https=True,
                    allowed_ports={443},
                )
                if not ok or safe_target is None:
                    return {"status": "BLOCKED_SSRF_GUARD", "error": reason}
                parsed_safe = urlparse(safe_target)
                host_key = (parsed_safe.hostname or "").lower()
                matched_host = next((h for h in effective_allowlist if h == host_key), None)
                if matched_host is None:
                    return {
                        "status": "BLOCKED_SSRF_GUARD",
                        "error": f"Destination host '{host_key}' is not allowlisted.",
                    }
                req_path = parsed_safe.path or "/"
                if parsed_safe.query:
                    req_path = f"{req_path}?{parsed_safe.query}"
                final_url = f"https://{matched_host}{req_path}"
                with client.stream("GET", final_url) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        loc = resp.headers.get("location")
                        if not loc:
                            return {
                                "status": "BLOCKED_SSRF_GUARD",
                                "error": "Redirect missing Location header.",
                            }
                        current_url = urljoin(final_url, loc)
                        continue
                    cl_raw = resp.headers.get("content-length")
                    if cl_raw and cl_raw.isdigit() and int(cl_raw) > max_bytes:
                        return {
                            "status": "BLOCKED_OVERSIZED_RESPONSE",
                            "error": f"Response exceeded max cap ({max_bytes} bytes).",
                        }
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            return {
                                "status": "BLOCKED_OVERSIZED_RESPONSE",
                                "error": f"Response exceeded max cap ({max_bytes} bytes).",
                            }
                    return {"status": f"HTTP_{resp.status_code}", "bytes": total}
        return {"status": "BLOCKED_SSRF_GUARD", "error": "Too many redirects."}
    except Exception as exc:
        logger.warning("external_feed_probe_failed", error=sanitize_exception_message(exc))
        return {
            "status": "LIVE_UNAVAILABLE",
            "error": f"External feed connection unavailable ({type(exc).__name__}).",
        }


def run_threat_intel_match_sweep(db: Session) -> dict[str, Any]:
    """Match active, unexpired local indicators against recent SecurityEvents and NetworkFlows."""
    now = utc_now()
    active_inds = (
        db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.is_active.is_(True),
                ThreatIndicator.expires_at > now,
            )
        )
        .scalars()
        .all()
    )
    by_val = {(i.indicator_type, i.indicator_value.lower()): i for i in active_inds}
    matches_recorded = 0

    flows = (
        db.execute(select(NetworkFlow).order_by(NetworkFlow.observed_at.desc()).limit(300))
        .scalars()
        .all()
    )
    for fl in flows:
        for t, v in (("IP", fl.dst_ip), ("IP", fl.src_ip), ("DOMAIN", fl.domain_query or "")):
            if not v:
                continue
            ind = by_val.get((t, v.lower()))
            if ind is not None:
                db.add(
                    ThreatIndicatorMatch(
                        indicator_id=ind.id,
                        matched_entity_ref=fl.src_ip,
                        matched_context="NETWORK_FLOW",
                        event_or_flow_id=fl.id,
                        confidence=ind.confidence,
                    )
                )
                matches_recorded += 1

    evts = (
        db.execute(select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(400))
        .scalars()
        .all()
    )
    for ev in evts:
        if ev.ip_address:
            ind = by_val.get(("IP", ev.ip_address.lower()))
            if ind is not None:
                db.add(
                    ThreatIndicatorMatch(
                        indicator_id=ind.id,
                        matched_entity_ref=ev.customer_id or ev.actor_email or ev.ip_address,
                        matched_context="SECURITY_EVENT",
                        event_or_flow_id=ev.id,
                        confidence=ind.confidence,
                    )
                )
                matches_recorded += 1
    db.flush()
    return {"active_indicators": len(active_inds), "matches_recorded": matches_recorded}
