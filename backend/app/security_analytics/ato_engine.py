"""Phase 6 Account Takeover (ATO) Detection & Versioned 0-100 ATO Risk Scoring Engine."""

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.security import utc_now
from app.models.banking import BankAccount, Beneficiary, Customer, Device, Transaction
from app.models.security_analytics import AtoAssessment, AtoIndicator, SecurityEntityProfile
from app.models.siem import ThreatIndicator
from app.models.telemetry import SecurityEvent

ATO_POLICY_VERSION = 1

# 18 ATO indicator catalog
ATO_INDICATOR_CATALOG: list[tuple[str, str, str, float, str]] = [
    (
        "ATO-01",
        "Repeated Authentication Failures",
        "MEDIUM",
        14.0,
        "Multiple failed logins in window.",
    ),
    (
        "ATO-02",
        "Password Spraying Indicator",
        "HIGH",
        16.0,
        "Source IP targeting distinct accounts.",
    ),
    (
        "ATO-03",
        "Credential Stuffing Indicator",
        "HIGH",
        16.0,
        "High rate of unknown-user attempts.",
    ),
    (
        "ATO-04",
        "Successful Auth After Failures",
        "HIGH",
        18.0,
        "Success closely following failure burst.",
    ),
    (
        "ATO-05",
        "Unrecognized Device Authentication",
        "MEDIUM",
        14.0,
        "Login from untrusted/new device.",
    ),
    ("ATO-06", "Unusual Login Hour", "LOW", 8.0, "Authentication during atypical night hours."),
    (
        "ATO-07",
        "Geographic Inconsistency",
        "MEDIUM",
        12.0,
        "Country/city shift vs customer baseline.",
    ),
    (
        "ATO-08",
        "Impossible-Travel Velocity Indicator",
        "HIGH",
        18.0,
        "Synthetic geo jump > 800 km/h.",
    ),
    ("ATO-09", "Unusual Password Reset Activity", "HIGH", 15.0, "Password/credential reset burst."),
    (
        "ATO-10",
        "Unexpected MFA Configuration Change",
        "CRITICAL",
        22.0,
        "MFA reset or disable event.",
    ),
    ("ATO-11", "Repeated MFA Challenge Failures", "HIGH", 16.0, "Multiple failed TOTP challenges."),
    ("ATO-12", "Suspicious Session Activity", "MEDIUM", 12.0, "Anomalous token refresh / replay."),
    (
        "ATO-13",
        "Concurrent Session Anomaly",
        "MEDIUM",
        12.0,
        "Distinct geo/IP overlapping sessions.",
    ),
    (
        "ATO-14",
        "Unusual Privilege Elevation",
        "CRITICAL",
        20.0,
        "Privilege/role change on identity.",
    ),
    (
        "ATO-15",
        "New Beneficiary After Auth Anomaly",
        "HIGH",
        18.0,
        "Beneficiary added post auth spike.",
    ),
    (
        "ATO-16",
        "Financial Transfer Following Anomaly",
        "CRITICAL",
        22.0,
        "Outbound transfer post anomaly.",
    ),
    (
        "ATO-17",
        "Auth From Known Threat Intel Infra",
        "CRITICAL",
        24.0,
        "Source IP hits local TI feed.",
    ),
    (
        "ATO-18",
        "Dormant Account Auth Awakening",
        "HIGH",
        15.0,
        "Auth activity after extended dormancy.",
    ),
]
_IND_META = {row[0]: row for row in ATO_INDICATOR_CATALOG}


def _risk_tier(score: float) -> str:
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 30.0:
        return "MEDIUM"
    return "LOW"


def _ensure_customer_profile(db: Session, customer: Customer) -> SecurityEntityProfile:
    prof = db.execute(
        select(SecurityEntityProfile).where(
            SecurityEntityProfile.entity_type == "CUSTOMER",
            SecurityEntityProfile.external_id == customer.id,
        )
    ).scalar_one_or_none()
    if prof is None:
        prof = SecurityEntityProfile(
            entity_type="CUSTOMER",
            external_id=customer.id,
            display_label=f"{customer.full_name} ({customer.customer_code})",
            role_or_category=customer.segment,
            department="RETAIL_OR_CORP_BANKING",
        )
        db.add(prof)
        db.flush()
    return prof


def assess_customer_ato_risk(
    db: Session,
    *,
    customer_id: str,
    window_hours: int = 24,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    correlation_id: str = "ato-assess",
) -> dict[str, Any]:
    """Compute contextual, explainable ATO risk score (0-100) without auto-freezing accounts."""
    customer = db.get(Customer, customer_id)
    if customer is None:
        raise ValueError(f"Customer {customer_id} not found.")

    now = utc_now()
    since = now - timedelta(hours=max(1, min(720, window_hours)))
    prof = _ensure_customer_profile(db, customer)

    events = (
        db.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.customer_id == customer_id,
                SecurityEvent.occurred_at >= since,
            )
            .order_by(SecurityEvent.occurred_at.asc())
            .limit(500)
        )
        .scalars()
        .all()
    )

    devices = db.execute(select(Device).where(Device.customer_id == customer_id)).scalars().all()
    accts = (
        db.execute(select(BankAccount).where(BankAccount.customer_id == customer_id))
        .scalars()
        .all()
    )
    acct_ids = [a.id for a in accts]

    benes = []
    recent_txns = []
    if acct_ids:
        benes = (
            db.execute(
                select(Beneficiary).where(
                    Beneficiary.customer_id == customer_id,
                    Beneficiary.created_at >= since,
                )
            )
            .scalars()
            .all()
        )
        recent_txns = (
            db.execute(
                select(Transaction).where(
                    Transaction.source_account_id.in_(acct_ids),
                    Transaction.created_at >= since,
                )
            )
            .scalars()
            .all()
        )

    ti_ips = {
        r.indicator_value.lower()
        for r in db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == "IP",
                ThreatIndicator.is_active.is_(True),
            )
        )
        .scalars()
        .all()
    }

    triggered: list[tuple[str, str, dict[str, Any]]] = []
    failed_events = [e for e in events if "FAIL" in e.event_type or "DENIED" in e.event_type]
    success_events = [e for e in events if "SUCCESS" in e.event_type or "LOGIN" in e.event_type]
    distinct_ips = {e.ip_address for e in events if e.ip_address}

    if len(failed_events) >= 3:
        triggered.append(
            (
                "ATO-01",
                f"{len(failed_events)} failed auth/security events.",
                {"count": len(failed_events)},
            )
        )
    if any("spray" in (e.metadata_json or "").lower() for e in events):
        triggered.append(("ATO-02", "Password spraying metadata flag observed.", {}))
    if any(
        "stuffing" in (e.metadata_json or "").lower()
        or "UNKNOWN_ACCOUNT" in (e.metadata_json or "")
        for e in events
    ):
        triggered.append(("ATO-03", "Credential stuffing pattern observed.", {}))
    if (
        failed_events
        and success_events
        and failed_events[0].occurred_at <= success_events[-1].occurred_at
    ):
        triggered.append(("ATO-04", "Successful session occurred after failure events.", {}))

    untrusted_devs = [
        d
        for d in devices
        if not d.is_trusted or d.registered_at.replace(tzinfo=since.tzinfo) >= since
    ]
    if untrusted_devs or any(e.event_type == "DEVICE_REGISTERED" for e in events):
        triggered.append(
            (
                "ATO-05",
                f"{len(untrusted_devs)} untrusted/newly registered device(s).",
                {"devices": len(untrusted_devs)},
            )
        )
    if any(e.occurred_at.hour in {0, 1, 2, 3, 4} for e in events):
        triggered.append(("ATO-06", "Late-night activity (00:00-04:59 UTC) detected.", {}))
    if len(distinct_ips) >= 2:
        triggered.append(
            (
                "ATO-07",
                f"Access across {len(distinct_ips)} distinct IP addresses.",
                {"ips": sorted(distinct_ips)[:5]},
            )
        )
    if any(
        "impossible" in (e.metadata_json or "").lower()
        or "geo_jump" in (e.metadata_json or "").lower()
        for e in events
    ):
        triggered.append(("ATO-08", "Synthetic impossible-travel marker present.", {}))
    if any("PASSWORD_RESET" in e.event_type for e in events):
        triggered.append(("ATO-09", "Password reset event in window.", {}))
    if any(
        "MFA" in e.event_type and ("RESET" in e.event_type or "DISABLED" in e.event_type)
        for e in events
    ):
        triggered.append(("ATO-10", "MFA configuration modification event detected.", {}))
    mfa_fails = [e for e in events if "MFA" in e.event_type and "FAIL" in e.event_type]
    if len(mfa_fails) >= 2:
        triggered.append(("ATO-11", f"{len(mfa_fails)} MFA verification failures.", {}))
    if any("REPLAY" in e.event_type or "REFRESH" in e.event_type for e in events):
        triggered.append(("ATO-12", "Suspicious session/token activity logged.", {}))
    if len(distinct_ips) >= 3:
        triggered.append(("ATO-13", "Concurrent multi-IP session footprint detected.", {}))
    if any("PRIVILEGE" in e.event_type or "ROLE" in e.event_type for e in events):
        triggered.append(("ATO-14", "Unexpected privilege/role change event.", {}))
    if benes and (failed_events or untrusted_devs):
        triggered.append(
            (
                "ATO-15",
                f"{len(benes)} new beneficiary added alongside auth anomaly.",
                {"benes": len(benes)},
            )
        )
    if recent_txns and (len(failed_events) >= 2 or untrusted_devs):
        triggered.append(
            (
                "ATO-16",
                f"{len(recent_txns)} outbound transfer(s) following auth/device anomaly.",
                {"txns": len(recent_txns)},
            )
        )
    ti_hits = [ip for ip in distinct_ips if ip.lower() in ti_ips]
    if ti_hits:
        triggered.append(
            (
                "ATO-17",
                f"Authentication from TI-flagged IP(s): {', '.join(ti_hits)}.",
                {"ti_ips": ti_hits},
            )
        )
    if (
        (now - customer.created_at.replace(tzinfo=now.tzinfo)).days >= 90
        and len(events) >= 2
        and len(recent_txns) >= 1
        and len(devices) <= 1
    ):
        triggered.append(("ATO-18", "Long-lived low-device account showing sudden activity.", {}))

    # Do NOT classify compromised solely from one unfamiliar IP: single-signal cap at 28
    raw_score = sum(_IND_META[code][3] for code, _, _ in triggered)
    if len(triggered) <= 1 and not ti_hits:
        raw_score = min(28.0, raw_score)
    score = round(min(100.0, raw_score), 2)
    tier = _risk_tier(score)
    confidence = round(min(0.95, 0.35 + 0.12 * len(triggered)), 3)

    alternatives = [
        "Customer travelling or roaming on mobile carrier NAT IP.",
        "Corporate VPN gateway or legitimate replacement handset.",
        "Typographical password/TOTP retries by genuine account holder.",
    ]
    recommendations = (
        [
            "Require out-of-band customer verification and step-up MFA challenge.",
            "Place active outbound transfer under analyst review (no auto permanent freeze).",
        ]
        if score >= 60.0
        else ["Continue contextual monitoring; do not restrict customer without corroboration."]
    )

    assess = AtoAssessment(
        assessment_code=f"ATO-{uuid.uuid4().hex[:8].upper()}",
        entity_profile_id=prof.id,
        subject_ref=customer.id,
        ato_risk_score=score,
        risk_tier=tier,
        confidence=confidence,
        policy_version=ATO_POLICY_VERSION,
        observation_window_hours=window_hours,
        triggered_count=len(triggered),
        legit_alternatives_json=json.dumps(alternatives),
        recommended_actions_json=json.dumps(recommendations),
        supporting_event_ids_json=json.dumps([e.id for e in events[:25]]),
    )
    db.add(assess)
    db.flush()

    for code, summary, meta in triggered:
        _, name, sev, wt, _ = _IND_META[code]
        db.add(
            AtoIndicator(
                assessment_id=assess.id,
                indicator_code=code,
                indicator_name=name,
                severity=sev,
                weight_contribution=wt,
                evidence_summary=summary[:255],
                metadata_json=json.dumps(meta, default=str),
            )
        )

    prof.associated_alert_count = int(
        db.execute(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.customer_id == customer_id)
        ).scalar_one()
    )
    prof.last_seen_at = now
    db.flush()

    if score >= 60.0:
        emit_security_event(
            db,
            event_type="ATO_RISK_ELEVATED",
            category="ACCOUNT_TAKEOVER",
            severity="CRITICAL" if score >= 80.0 else "HIGH",
            summary=f"ATO risk score {score}/100 ({tier}) for customer {customer.customer_code}",
            actor_user_id=actor_user_id,
            customer_id=customer_id,
            correlation_id=correlation_id,
            metadata={"assessment_code": assess.assessment_code, "triggered": len(triggered)},
        )

    if actor_email:
        record_audit_log(
            db,
            action="ATO_ASSESSMENT_EXECUTED",
            resource_type="ato_assessment",
            resource_id=assess.id,
            outcome="SUCCESS",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"customer_id": customer_id, "score": score, "tier": tier},
        )
    db.flush()

    return {
        "assessment_id": assess.id,
        "assessment_code": assess.assessment_code,
        "customer_id": customer_id,
        "entity_profile_id": prof.id,
        "ato_risk_score": score,
        "score_disclaimer": (
            "Composite ATO risk score (0-100), not a calibrated compromise probability."
        ),
        "risk_tier": tier,
        "confidence": confidence,
        "policy_version": ATO_POLICY_VERSION,
        "triggered_indicators": [
            {
                "code": code,
                "name": _IND_META[code][1],
                "severity": _IND_META[code][2],
                "weight": _IND_META[code][3],
                "summary": summary,
            }
            for code, summary, _ in triggered
        ],
        "legitimate_alternatives": alternatives,
        "recommended_actions": recommendations,
        "auto_permanent_suspension": False,
    }
