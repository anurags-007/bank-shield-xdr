"""Deterministic SIEM Multi-Event Correlation Engine (extensible for Phase 7)."""

from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.siem import AlertSuppression
from app.models.telemetry import SecurityEvent
from app.siem.rule_engine import _create_or_dedup_alert


def run_correlation_engine(
    db: Session,
    *,
    events: list[SecurityEvent],
    window_seconds: int = 1800,
) -> dict[str, Any]:
    """Detect multi-source and sequence attack patterns across correlated entities."""
    if not events:
        return {"correlations_found": 0, "alerts_created": 0, "alerts_deduplicated": 0}

    now = utc_now()
    active_sups = list(
        db.execute(
            select(AlertSuppression).where(
                AlertSuppression.is_active.is_(True), AlertSuppression.expires_at > now
            )
        )
        .scalars()
        .all()
    )

    created = 0
    deduped = 0
    found = 0
    window = timedelta(seconds=window_seconds)

    def _emit(
        rule_code: str,
        title: str,
        desc: str,
        severity: str,
        mitre: list[str],
        recs: str,
        entity_key: str,
        evts: list[SecurityEvent],
    ) -> None:
        nonlocal created, deduped, found
        found += 1
        _, was_deduped = _create_or_dedup_alert(
            db,
            rule=None,
            rule_code=rule_code,
            rule_version=1,
            title=title,
            description=desc,
            severity=severity,
            confidence=92,
            mitre_ids=mitre,
            recommendations=recs,
            entity_key=entity_key,
            matched_events=evts,
            active_suppressions=active_sups,
        )
        if was_deduped:
            deduped += 1
        else:
            created += 1

    # Group events by customer_id, actor_user_id, and ip_address
    by_customer: dict[str, list[SecurityEvent]] = defaultdict(list)
    by_user: dict[str, list[SecurityEvent]] = defaultdict(list)
    by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)

    for e in events:
        if e.customer_id:
            by_customer[e.customer_id].append(e)
        if e.actor_user_id:
            by_user[e.actor_user_id].append(e)
        if e.ip_address:
            by_ip[e.ip_address].append(e)

    # 1. CORR-ATO-CHAIN: Auth failure + Device/Beneficiary + Suspicious Transfer
    for cid, evts in by_customer.items():
        evts.sort(key=lambda x: x.occurred_at)
        auth_fails = [e for e in evts if e.event_type in {"AUTH_LOGIN_FAILED", "AUTH_MFA_FAILED"}]
        dev_or_ben = [e for e in evts if e.event_type in {"DEVICE_REGISTERED", "BENEFICIARY_ADDED"}]
        susp_txns = [
            e
            for e in evts
            if e.event_type
            in {
                "ATO_SUSPICIOUS_TRANSFER",
                "TRANSACTION_LIMIT_VIOLATION",
                "TRANSACTION_HELD_COOLING_BENEFICIARY",
                "TRANSACTION_CREATED",
                "TRANSACTION_EXECUTED",
            }
            and (e.severity in {"HIGH", "CRITICAL"} or e.synthetic_label == "ATO_SUSPECT")
        ]
        if auth_fails and (dev_or_ben or susp_txns) and susp_txns:
            combined = auth_fails[:5] + dev_or_ben[:5] + susp_txns[:5]
            if (
                max(x.occurred_at for x in combined) - min(x.occurred_at for x in combined)
            ) <= window:
                _emit(
                    "CORR-ATO-CHAIN",
                    f"Correlated Account Takeover Sequence (Customer {cid[:8]})",
                    (
                        "Detected authentication anomaly followed by device/beneficiary "
                        "change and suspicious financial transfer."
                    ),
                    "CRITICAL",
                    ["T1110", "T1078"],
                    (
                        "Suspend active customer sessions, hold pending transfers, and "
                        "perform out-of-band verification."
                    ),
                    f"cust:{cid}",
                    combined,
                )

    # 2. CORR-APPROVAL-ABUSE: Maker-checker self-approval + modification or replay
    for uid, evts in by_user.items():
        approval_abuses = [
            e
            for e in evts
            if e.event_type
            in {
                "UNAUTHORIZED_APPROVAL_ATTEMPT",
                "APPROVAL_REPLAY_BLOCKED",
                "TRANSACTION_MODIFIED_APPROVAL_INVALIDATED",
            }
        ]
        if len(approval_abuses) >= 2:
            _emit(
                "CORR-APPROVAL-ABUSE",
                f"Correlated Maker-Checker Policy Abuse (User {uid[:8]})",
                (
                    "Multiple dual-control violations (self-approval, replay, or "
                    "post-submit modification) detected."
                ),
                "HIGH",
                [],
                "Review operator approval privileges and inspect related transactions.",
                f"user_appr:{uid}",
                approval_abuses,
            )

        # 3. CORR-INSIDER-EXFIL: Insider record access + bulk export or privilege escalation
        insider_evts = [
            e
            for e in evts
            if e.event_type
            in {
                "INSIDER_BULK_RECORD_ACCESS",
                "BULK_DATA_EXPORT",
                "UNAUTHORIZED_PRIVILEGE_ESCALATION",
                "DETECTION_RULE_DISABLED",
            }
        ]
        if len(insider_evts) >= 2:
            _emit(
                "CORR-INSIDER-EXFIL",
                f"Correlated Insider Anomaly Activity (User {uid[:8]})",
                "Unusual bulk record access combined with export or privilege/control change.",
                "CRITICAL",
                ["T1087", "T1567"],
                "Escalate to SOC Manager and HR/Security Governance for authorized review.",
                f"user_ins:{uid}",
                insider_evts,
            )

        # 4. CORR-AUTH-FIN-COMBO: User failed auth + high-severity banking event
        u_auth_fail = [e for e in evts if e.event_type in {"AUTH_LOGIN_FAILED", "AUTH_MFA_FAILED"}]
        u_fin_high = [
            e
            for e in evts
            if e.category in {"BANKING", "LEDGER", "FRAUD_INDICATOR"}
            and e.severity in {"HIGH", "CRITICAL"}
        ]
        if u_auth_fail and u_fin_high:
            combined = u_auth_fail[:5] + u_fin_high[:5]
            if (
                max(x.occurred_at for x in combined) - min(x.occurred_at for x in combined)
            ) <= window:
                _emit(
                    "CORR-AUTH-FIN-COMBO",
                    f"Auth Anomaly + High-Risk Financial Event (User {uid[:8]})",
                    (
                        "Authentication failures correlated with high-severity banking "
                        "or ledger activity."
                    ),
                    "HIGH",
                    ["T1078"],
                    "Verify session integrity and review recent financial operations.",
                    f"user_authfin:{uid}",
                    combined,
                )

    # 5. CORR-ACCESS-CONTROL-BURST: Repeated BOLA / 403 / 401 from same IP
    for ip, evts in by_ip.items():
        ac_evts = [
            e
            for e in evts
            if e.event_type
            in {
                "UNAUTHORIZED_ACCOUNT_ACCESS",
                "ACCESS_CONTROL_VIOLATION",
                "API_HTTP_403",
                "API_RESOURCE_ENUMERATION",
            }
        ]
        if len(ac_evts) >= 3:
            _emit(
                "CORR-ACCESS-CONTROL-BURST",
                f"Correlated Access-Control Probing from {ip}",
                (
                    "Repeated unauthorized account access or BOLA/HTTP 403 violations "
                    "from a single IP."
                ),
                "HIGH",
                ["T1087"],
                "Block or rate-limit source IP and audit targeted user sessions.",
                f"ip_ac:{ip}",
                ac_evts[:20],
            )

    # 6. CORR-INTEGRITY-FAILURE: Ledger reconciliation or audit chain failure
    integrity_evts = [
        e
        for e in events
        if e.event_type in {"LEDGER_RECONCILIATION_FAILED", "AUDIT_CHAIN_INTEGRITY_FAILED"}
    ]
    if integrity_evts:
        _emit(
            "CORR-INTEGRITY-FAILURE",
            "Correlated Financial / Forensic Integrity Failure",
            "Critical ledger reconciliation or audit hash-chain verification failure detected.",
            "CRITICAL",
            ["T1070"],
            "Initiate immediate incident response and preserve database forensic evidence.",
            "global_integrity",
            integrity_evts,
        )

    db.commit()
    return {
        "correlations_found": found,
        "alerts_created": created,
        "alerts_deduplicated": deduped,
    }
