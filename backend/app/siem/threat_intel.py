"""Local synthetic threat intelligence matching & event enrichment (zero external leaks)."""

import json
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.siem import ThreatIndicator

# Reserved TEST-NET / .invalid synthetic indicators only
DEFAULT_SYNTHETIC_INDICATORS: list[tuple[str, str, str, int, str]] = [
    ("IP", "198.51.100.66", "C2_BOTNET_SIM", 92, "LOCAL_SYNTHETIC_TI"),
    ("IP", "203.0.113.99", "CREDENTIAL_STUFFING_EXIT_SIM", 88, "LOCAL_SYNTHETIC_TI"),
    ("DOMAIN", "mule-c2.sim.invalid", "MULE_INFRA_SIM", 90, "LOCAL_SYNTHETIC_TI"),
    (
        "URL",
        "http://dropper.sim.invalid/payload.bin",
        "MALWARE_DROPPER_SIM",
        95,
        "LOCAL_SYNTHETIC_TI",
    ),
    (
        "SHA256",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "EICAR_TEST_FIXTURE",
        100,
        "LOCAL_SYNTHETIC_TI",
    ),
]


def ensure_default_indicators(db: Session) -> int:
    now = utc_now()
    created = 0
    for ind_type, ind_val, tag, conf, src in DEFAULT_SYNTHETIC_INDICATORS:
        existing = db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == ind_type,
                ThreatIndicator.indicator_value == ind_val,
            )
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                ThreatIndicator(
                    indicator_type=ind_type,
                    indicator_value=ind_val,
                    threat_tag=tag,
                    confidence=conf,
                    source=src,
                    is_active=True,
                    first_seen_at=now,
                    last_seen_at=now,
                    expires_at=now + timedelta(days=365),
                )
            )
            created += 1
    if created:
        db.flush()
    return created


def load_active_indicator_map(db: Session) -> dict[tuple[str, str], ThreatIndicator]:
    now = utc_now()
    rows = (
        db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.is_active.is_(True),
                ThreatIndicator.expires_at > now,
            )
        )
        .scalars()
        .all()
    )
    return {(r.indicator_type, r.indicator_value.lower()): r for r in rows}


def enrich_event_dict_with_ti(
    normalized: dict[str, Any], indicator_map: dict[tuple[str, str], ThreatIndicator]
) -> dict[str, Any]:
    """Match IP, destination IP, domain, URL, or file hash against local TI cache."""
    meta = dict(normalized.get("metadata") or {})
    candidates: list[tuple[str, str]] = []

    if normalized.get("ip_address"):
        candidates.append(("IP", str(normalized["ip_address"]).lower()))
    if normalized.get("destination_ip"):
        candidates.append(("IP", str(normalized["destination_ip"]).lower()))
    for field, ind_type in (
        ("domain", "DOMAIN"),
        ("url", "URL"),
        ("file_hash", "SHA256"),
        ("sha256", "SHA256"),
    ):
        if meta.get(field):
            candidates.append((ind_type, str(meta[field]).lower()))

    matches: list[dict[str, Any]] = []
    for ind_type, val in candidates:
        hit = indicator_map.get((ind_type, val))
        if hit is not None:
            matches.append(
                {
                    "indicator_type": hit.indicator_type,
                    "indicator_value": hit.indicator_value,
                    "threat_tag": hit.threat_tag,
                    "confidence": hit.confidence,
                    "source": hit.source,
                }
            )

    if matches:
        meta["ti_matched"] = True
        meta["ti_matches"] = matches
        normalized["metadata"] = meta
        normalized["metadata_json"] = json.dumps(
            meta, sort_keys=True, separators=(",", ":"), default=str
        )
        # Escalate severity to at least HIGH when high-confidence TI matches
        if normalized["severity"] in {"INFO", "LOW", "MEDIUM"}:
            normalized["severity"] = "HIGH"
    return normalized
