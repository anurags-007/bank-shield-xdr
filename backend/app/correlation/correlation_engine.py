"""Phase 7 Cross-Domain Temporal Correlation Engine & 28 CORR7 Rules."""

import json
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import canonical_sha256, utc_now
from app.correlation.signals_and_lineage import sync_all_engine_signals_and_links
from app.models.correlation import (
    CorrelationJob,
    CorrelationMatch,
    CorrelationMatchSignal,
    CorrelationProcessingCheckpoint,
    CorrelationRule,
    CorrelationRuleExecution,
    CorrelationRuleVersion,
    UnifiedSecuritySignal,
)

SUPPORTED_WINDOWS_SECONDS = (60, 300, 900, 1800, 3600, 21600, 86400, 604800)

# 28 Non-Duplicate Cross-Domain Correlation Rules across 6 families
# Tuple: (code, fam, name, sev, win_s, min_indep, ordered, req_srcs, mitre, logic, obj, fp, fin)
CORR7_RULES_CATALOG: list[tuple[Any, ...]] = [
    # 1. ATO & Financial Fraud (5)
    (
        "CORR7-ATO-001",
        "ATO_FRAUD",
        "Auth Anomalies Followed by Fraudulent Transfer",
        "CRITICAL",
        3600,
        2,
        True,
        ["ATO", "FRAUD_ML"],
        ["T1078"],
        {"required_modules": ["ATO", "FRAUD_ML"]},
        "Correlate identity takeover telemetry with anomalous financial payment.",
        "Legitimate customer traveling immediately before urgent transfer.",
        "Account takeover monetization",
    ),
    (
        "CORR7-ATO-002",
        "ATO_FRAUD",
        "New Device + Account Security Change + Transfer",
        "CRITICAL",
        7200,
        2,
        False,
        ["SIEM_ALERT", "ATO", "FRAUD_ML"],
        ["T1098"],
        {"required_modules": ["ATO", "SIEM_ALERT"]},
        "Correlate device registration / MFA change with outbound payment.",
        "Handset upgrade with customer self-initiated MFA re-enrollment.",
        "Credential hijacking + payout",
    ),
    (
        "CORR7-ATO-003",
        "ATO_FRAUD",
        "Credential Change + Rapid Beneficiary Activity",
        "HIGH",
        7200,
        2,
        False,
        ["ATO", "SIEM_ALERT"],
        ["T1098"],
        {"required_modules": ["SIEM_ALERT", "ATO"]},
        "Correlate credential reset / failure burst with beneficiary addition.",
        "Scheduled password hygiene update followed by rent setup.",
        "Beneficiary staging post-ATO",
    ),
    (
        "CORR7-ATO-004",
        "ATO_FRAUD",
        "Session Replay Anomaly + High-Risk Transaction",
        "CRITICAL",
        1800,
        2,
        False,
        ["SIEM_ALERT", "FRAUD_ML"],
        ["T1078"],
        {"required_modules": ["FRAUD_ML", "SIEM_ALERT"]},
        "Correlate concurrent/replayed session signal with risky payment.",
        "Mobile network handoff during checkout.",
        "Session hijacking financial loss",
    ),
    (
        "CORR7-ATO-005",
        "ATO_FRAUD",
        "Threat Intel Hit + Corroborated Identity Anomaly",
        "CRITICAL",
        3600,
        2,
        False,
        ["THREAT_INTEL", "ATO"],
        ["T1078"],
        {"required_modules": ["THREAT_INTEL", "ATO"]},
        "Correlate active TI IP match with identity anomaly indicators.",
        "Shared carrier NAT / VPN exit overlapping historical TI entry.",
        "Malicious infra account access",
    ),
    # 2. Mule Account Intelligence (5)
    (
        "CORR7-MULE-001",
        "MULE_INTEL",
        "High-Risk Transaction Linked to Mule Graph Cluster",
        "CRITICAL",
        86400,
        2,
        False,
        ["FRAUD_ML", "MULE_GRAPH"],
        [],
        {"required_modules": ["FRAUD_ML", "MULE_GRAPH"]},
        "Correlate high ML fraud score with graph layering or fan-in rule.",
        "High-volume merchant aggregator onboarding batch.",
        "Mule network cash-out",
    ),
    (
        "CORR7-MULE-002",
        "MULE_INTEL",
        "ATO Indicators Linked to Suspected Mule Beneficiaries",
        "CRITICAL",
        86400,
        2,
        False,
        ["ATO", "MULE_GRAPH"],
        ["T1078"],
        {"required_modules": ["ATO", "MULE_GRAPH"]},
        "Join compromised customer identity to downstream mule graph account.",
        "Family shared device across joint accounts.",
        "Compromised sender -> mule funnel",
    ),
    (
        "CORR7-MULE-003",
        "MULE_INTEL",
        "Multiple Suspicious Transactions Connected in Graph",
        "HIGH",
        86400,
        2,
        False,
        ["MULE_GRAPH", "SIEM_ALERT"],
        [],
        {"required_modules": ["MULE_GRAPH", "SIEM_ALERT"]},
        "Aggregate multi-transaction risk inside shared financial graph cluster.",
        "Corporate treasury sweeping across subsidiaries.",
        "Syndicate layering",
    ),
    (
        "CORR7-MULE-004",
        "MULE_INTEL",
        "Suspicious Account Cluster With Independent Security Evidence",
        "HIGH",
        604800,
        2,
        False,
        ["MULE_GRAPH", "THREAT_INTEL"],
        [],
        {"required_modules": ["MULE_GRAPH", "THREAT_INTEL"]},
        "Require independent security indicator alongside mule community match.",
        "Cooperative community pool sharing merchant proxy.",
        "Networked financial crime",
    ),
    (
        "CORR7-MULE-005",
        "MULE_INTEL",
        "Financial Network Anomaly With Compromised Identity",
        "CRITICAL",
        86400,
        2,
        False,
        ["MULE_GRAPH", "UEBA"],
        ["T1078"],
        {"required_modules": ["MULE_GRAPH", "UEBA"]},
        "Correlate UEBA behavioural outlier with mule transfer topology.",
        "Customer business expansion changing counterparty pattern.",
        "Compromised mule recruitment",
    ),
    # 3. Insider Threat & Approval Abuse (5)
    (
        "CORR7-INS-001",
        "INSIDER_ABUSE",
        "Employee UEBA Outlier + Suspicious Approval Velocity",
        "CRITICAL",
        86400,
        2,
        False,
        ["UEBA", "INSIDER"],
        ["T1078.003"],
        {"required_modules": ["INSIDER", "UEBA"]},
        "Combine employee peer deviation with abnormal approval frequency.",
        "End-of-quarter corporate settlement surge.",
        "Collusive checker abuse",
    ),
    (
        "CORR7-INS-002",
        "INSIDER_ABUSE",
        "Privilege Change + Unauthorized Sensitive Record Access",
        "CRITICAL",
        3600,
        2,
        True,
        ["INSIDER", "SIEM_ALERT"],
        ["T1098"],
        {"required_modules": ["INSIDER", "SIEM_ALERT"]},
        "Sequence of role elevation or RBAC denial and sensitive export.",
        "Authorized emergency audit drill.",
        "Insider privilege escalation",
    ),
    (
        "CORR7-INS-003",
        "INSIDER_ABUSE",
        "Abnormal Employee Access + Suspicious Financial Activity",
        "HIGH",
        86400,
        2,
        False,
        ["INSIDER", "FRAUD_ML"],
        ["T1567"],
        {"required_modules": ["INSIDER", "FRAUD_ML"]},
        "Correlate employee access anomaly with high-risk banking transaction.",
        "Branch manager assisting VIP walk-in wire.",
        "Insider-assisted fraud",
    ),
    (
        "CORR7-INS-004",
        "INSIDER_ABUSE",
        "Maker-Checker Violation + Identity Anomaly",
        "CRITICAL",
        3600,
        2,
        False,
        ["MAKER_CHECKER", "INSIDER"],
        ["T1078.003"],
        {"required_modules": ["MAKER_CHECKER", "INSIDER"]},
        "Join deterministic dual-control rejection with insider indicators.",
        "Misunderstood maker-checker training workflow.",
        "Control bypass collusion",
    ),
    (
        "CORR7-INS-005",
        "INSIDER_ABUSE",
        "Employee Security Findings Connected to Financial Entities",
        "HIGH",
        604800,
        2,
        False,
        ["INSIDER", "ENDPOINT"],
        ["T1078.003"],
        {"required_modules": ["INSIDER", "ENDPOINT"]},
        "Link operator workstation alert to employee banking operations.",
        "Scheduled IT patch script on admin workstation.",
        "Compromised employee terminal",
    ),
    # 4. API & Application Security (4)
    (
        "CORR7-API-001",
        "API_SECURITY",
        "Repeated Authz Failures + Suspicious Account Activity",
        "HIGH",
        3600,
        2,
        False,
        ["API_SECURITY", "ATO"],
        ["T1087"],
        {"required_modules": ["API_SECURITY", "ATO"]},
        "Correlate OWASP BOLA/403 probing with customer/account anomalies.",
        "Misconfigured frontend client polling unauthorized IDs.",
        "Automated account enumeration",
    ),
    (
        "CORR7-API-002",
        "API_SECURITY",
        "Abnormal API Usage + Sensitive Business-Flow Anomaly",
        "HIGH",
        3600,
        2,
        False,
        ["API_SECURITY", "FRAUD_ML"],
        ["T1190"],
        {"required_modules": ["API_SECURITY", "FRAUD_ML"]},
        "Correlate API rate/BOPLA abuse with suspicious payment submission.",
        "High-frequency legitimate batch API integration.",
        "Scripted payment abuse",
    ),
    (
        "CORR7-API-003",
        "API_SECURITY",
        "Service-Account Anomaly + Privileged API Calls",
        "CRITICAL",
        3600,
        2,
        False,
        ["API_SECURITY", "UEBA"],
        ["T1078"],
        {"required_modules": ["API_SECURITY", "UEBA"]},
        "Correlate API error spikes with service account UEBA deviation.",
        "CI/CD deployment smoke test rotation.",
        "Compromised API key / token",
    ),
    (
        "CORR7-API-004",
        "API_SECURITY",
        "OWASP API Finding Linked to Financial Anomaly",
        "HIGH",
        7200,
        2,
        False,
        ["API_SECURITY", "SIEM_ALERT"],
        ["T1190"],
        {"required_modules": ["API_SECURITY", "SIEM_ALERT"]},
        "Join SSRF/BOPLA/rate findings to banking SIEM security alert.",
        "Automated vulnerability scanner during maintenance window.",
        "Exploitation targeting payments",
    ),
    # 5. Network & Endpoint Security (4)
    (
        "CORR7-NET-001",
        "NETWORK_ENDPOINT",
        "Endpoint Security Finding + Suspicious Network Flow",
        "CRITICAL",
        3600,
        2,
        False,
        ["ENDPOINT", "NETWORK"],
        ["T1071"],
        {"required_modules": ["ENDPOINT", "NETWORK"]},
        "Correlate Windows/Linux endpoint alert with Suricata/Zeek egress.",
        "Authorized security scanner + endpoint test fixture.",
        "Host compromise + C2 beacon",
    ),
    (
        "CORR7-NET-002",
        "NETWORK_ENDPOINT",
        "Threat Intel Match + Endpoint Process Anomaly",
        "CRITICAL",
        3600,
        2,
        False,
        ["THREAT_INTEL", "ENDPOINT"],
        ["T1059"],
        {"required_modules": ["THREAT_INTEL", "ENDPOINT"]},
        "Join active TI match with suspicious PowerShell/auditd execution.",
        "Red-team simulation fixture verification.",
        "Malware execution & staging",
    ),
    (
        "CORR7-NET-003",
        "NETWORK_ENDPOINT",
        "Internal Lateral Network Activity + Privileged Identity",
        "HIGH",
        3600,
        2,
        False,
        ["NETWORK", "INSIDER"],
        ["T1021"],
        {"required_modules": ["NETWORK", "INSIDER"]},
        "Correlate SMB/WinRM east-west hop with admin/insider anomaly.",
        "Authorized IT remote patching session.",
        "Lateral movement to CBS",
    ),
    (
        "CORR7-NET-004",
        "NETWORK_ENDPOINT",
        "Endpoint Finding Associated With Banking App Host",
        "HIGH",
        7200,
        2,
        False,
        ["ENDPOINT", "API_SECURITY"],
        ["T1059"],
        {"required_modules": ["ENDPOINT", "API_SECURITY"]},
        "Correlate host alert on API gateway with API error spikes.",
        "Server restart causing transient HTTP 5xx.",
        "Compromised banking app node",
    ),
    # 6. Integrity & Multi-Domain Security (5)
    (
        "CORR7-INT-001",
        "INTEGRITY_MULTI",
        "Audit Integrity Anomaly + Privileged Activity",
        "CRITICAL",
        3600,
        2,
        False,
        ["SIEM_ALERT", "INSIDER"],
        ["T1562"],
        {"required_modules": ["SIEM_ALERT", "INSIDER"]},
        "Correlate audit/rule modification signal with insider activity.",
        "Authorized rule versioning migration.",
        "Evidence tampering attempt",
    ),
    (
        "CORR7-INT-002",
        "INTEGRITY_MULTI",
        "Three+ Independent High-Risk Domains on Single Entity",
        "CRITICAL",
        86400,
        3,
        False,
        ["ATO", "FRAUD_ML", "MULE_GRAPH"],
        ["T1078"],
        {"min_distinct_modules": 3},
        "Escalate when >= 3 distinct modules flag the same entity independently.",
        "Correlated lab attack simulation.",
        "Multi-stage banking kill chain",
    ),
    (
        "CORR7-INT-003",
        "INTEGRITY_MULTI",
        "Financial Integrity Violation + Security Anomalies",
        "CRITICAL",
        3600,
        2,
        False,
        ["MAKER_CHECKER", "SIEM_ALERT"],
        ["T1565"],
        {"required_modules": ["MAKER_CHECKER", "SIEM_ALERT"]},
        "Join maker-checker/ledger rejection with SIEM anomaly.",
        "Automated integration test exercising negative cases.",
        "Financial control subversion",
    ),
    (
        "CORR7-INT-004",
        "INTEGRITY_MULTI",
        "Coordinated Multi-Entity Security Sequence",
        "HIGH",
        86400,
        2,
        False,
        ["ATO", "NETWORK"],
        ["T1078"],
        {"required_modules": ["ATO", "NETWORK"]},
        "Correlate network/TI indicators affecting banking entity access.",
        "Shared office corporate egress traffic.",
        "Coordinated attack campaign",
    ),
    (
        "CORR7-INT-005",
        "INTEGRITY_MULTI",
        "Telemetry Degradation During Suspicious Activity",
        "HIGH",
        3600,
        2,
        False,
        ["ENDPOINT", "SIEM_ALERT"],
        ["T1562"],
        {"required_modules": ["ENDPOINT", "SIEM_ALERT"]},
        "Correlate security tool tampering with concurrent alerts.",
        "Scheduled agent upgrade window.",
        "Defense evasion during intrusion",
    ),
]


def _ensure_utc(dt: datetime) -> datetime:
    now = utc_now()
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=now.tzinfo)


def ensure_default_correlation_rules(db: Session) -> dict[str, int]:
    created = 0
    for spec in CORR7_RULES_CATALOG:
        (
            code,
            fam,
            name,
            sev,
            win_s,
            min_indep,
            ordered,
            req_srcs,
            mitre,
            logic,
            obj,
            fp,
            fin_ctx,
        ) = spec
        existing = db.execute(
            select(CorrelationRule).where(CorrelationRule.rule_code == code)
        ).scalar_one_or_none()
        if existing is not None:
            continue
        logic_json = json.dumps(logic, sort_keys=True)
        rule = CorrelationRule(
            rule_code=code,
            family=fam,
            name=name,
            objective=obj,
            current_version=1,
            required_sources_json=json.dumps(req_srcs),
            required_entities_json=json.dumps(["customer_or_account_or_employee"]),
            correlation_logic_json=logic_json,
            window_seconds=win_s,
            min_independent_evidence=min_indep,
            sequence_ordered=ordered,
            severity=sev,
            base_confidence=0.82 if sev == "CRITICAL" else 0.72,
            false_positive_notes=fp,
            mitre_techniques_json=json.dumps(mitre),
            financial_crime_context=fin_ctx,
            is_enabled=True,
            telemetry_available=True,
        )
        db.add(rule)
        db.flush()
        db.add(
            CorrelationRuleVersion(
                rule_id=rule.id,
                version=1,
                correlation_logic_json=logic_json,
                window_seconds=win_s,
                min_independent_evidence=min_indep,
                change_reason="Phase 7 initial 28-rule cross-domain correlation catalog",
            )
        )
        created += 1

    chk = db.execute(
        select(CorrelationProcessingCheckpoint).where(
            CorrelationProcessingCheckpoint.pipeline_name == "UNIFIED_CORRELATION_MAIN"
        )
    ).scalar_one_or_none()
    if chk is None:
        db.add(
            CorrelationProcessingCheckpoint(
                pipeline_name="UNIFIED_CORRELATION_MAIN",
                last_watermark_at=utc_now() - timedelta(days=30),
                signals_processed_total=0,
                status="HEALTHY",
            )
        )
    db.flush()
    return {"total_rules": len(CORR7_RULES_CATALOG), "created": created}


def _primary_entity_key(sig: UnifiedSecuritySignal) -> tuple[str, str] | None:
    if sig.customer_id:
        return ("CUSTOMER", sig.customer_id)
    if sig.employee_id:
        return ("EMPLOYEE", sig.employee_id)
    if sig.bank_account_id:
        return ("BANK_ACCOUNT", sig.bank_account_id)
    if sig.endpoint_id:
        return ("ENDPOINT", sig.endpoint_id)
    if sig.api_client_ref:
        return ("API_CLIENT", sig.api_client_ref)
    if sig.transaction_id:
        return ("TRANSACTION", sig.transaction_id)
    return None


def run_temporal_correlation_pass(
    db: Session,
    *,
    job_type: str = "INCREMENTAL",
    window_hours: int = 168,
    simulate_crash: bool = False,
) -> dict[str, Any]:
    """Run event-time cross-domain correlation respecting lineage, watermarks, and idempotency."""
    t0 = time.perf_counter()
    ensure_default_correlation_rules(db)
    job_code = f"CORRJOB-{uuid.uuid4().hex[:8].upper()}"

    chk = db.execute(
        select(CorrelationProcessingCheckpoint).where(
            CorrelationProcessingCheckpoint.pipeline_name == "UNIFIED_CORRELATION_MAIN"
        )
    ).scalar_one()

    if simulate_crash:
        # Fail-safe simulated crash prior to watermark advance (never mutates ledger)
        job = CorrelationJob(
            job_code=job_code,
            job_type="CRASH_SIMULATION",
            status="FAILED_RECOVERABLE",
            error_message=(
                "Simulated correlation worker crash prior to watermark advance (safe rollback)."
            ),
        )
        db.add(job)
        chk.status = "RECOVERING"
        db.flush()
        return {
            "job_code": job_code,
            "status": "FAILED_RECOVERABLE",
            "checkpoint_watermark": chk.last_watermark_at.isoformat(),
        }

    sync_res = sync_all_engine_signals_and_links(db)

    now = utc_now()
    since = now - timedelta(hours=max(1, min(720, window_hours)))
    all_signals = (
        db.execute(
            select(UnifiedSecuritySignal)
            .where(
                UnifiedSecuritySignal.occurred_at >= since,
                UnifiedSecuritySignal.expires_at > now,
            )
            .order_by(UnifiedSecuritySignal.occurred_at.asc())
            .limit(3000)
        )
        .scalars()
        .all()
    )

    rules = (
        db.execute(select(CorrelationRule).where(CorrelationRule.is_enabled.is_(True)))
        .scalars()
        .all()
    )

    # Group signals by entity key (strictly using event occurred_at for temporal windows!)
    by_entity: dict[tuple[str, str], list[UnifiedSecuritySignal]] = defaultdict(list)
    for sig in all_signals:
        ek = _primary_entity_key(sig)
        if ek is not None:
            by_entity[ek].append(sig)

    matches_created = 0
    late_included_total = 0
    prev_watermark = _ensure_utc(chk.last_watermark_at)

    for rule in rules:
        r_t0 = time.perf_counter()
        logic = json.loads(rule.correlation_logic_json)
        req_mods = set(logic.get("required_modules") or [])
        min_distinct_mods = int(logic.get("min_distinct_modules") or len(req_mods) or 2)
        rule_matches = 0

        for (etype, eid), sigs in by_entity.items():
            # Sliding event-time evaluation: anchor at latest signal within window
            sigs_sorted = sorted(sigs, key=lambda s: _ensure_utc(s.occurred_at))
            anchor_end = _ensure_utc(sigs_sorted[-1].occurred_at)
            win_start = anchor_end - timedelta(seconds=rule.window_seconds)
            in_win = [s for s in sigs_sorted if _ensure_utc(s.occurred_at) >= win_start]

            # Filter independent root evidence groups (prevent double-counting same event!)
            unique_roots: dict[str, UnifiedSecuritySignal] = {}
            for s in in_win:
                if s.root_event_id not in unique_roots:
                    unique_roots[s.root_event_id] = s

            mods_present = {s.source_module for s in in_win}
            if req_mods and not req_mods.issubset(mods_present):
                continue
            if len(mods_present) < min_distinct_mods:
                continue
            if len(unique_roots) < rule.min_independent_evidence:
                continue

            # Ordered sequence check if required (modules must appear in chronological event order)
            if rule.sequence_ordered and len(logic.get("required_modules") or []) >= 2:
                seq_mods = list(logic["required_modules"])
                first_ts = {}
                for s in in_win:
                    if s.source_module not in first_ts:
                        first_ts[s.source_module] = _ensure_utc(s.occurred_at)
                if not all(
                    first_ts[seq_mods[i]] <= first_ts[seq_mods[i + 1]]
                    for i in range(len(seq_mods) - 1)
                ):
                    continue

            fp = canonical_sha256({"rule": rule.rule_code, "etype": etype, "eid": eid})
            late_cnt = sum(1 for s in in_win if _ensure_utc(s.occurred_at) < prev_watermark)
            late_included_total += late_cnt

            existing_m = db.execute(
                select(CorrelationMatch).where(CorrelationMatch.match_fingerprint == fp)
            ).scalar_one_or_none()
            if existing_m is None:
                m = CorrelationMatch(
                    match_code=f"CMAT-{uuid.uuid4().hex[:8].upper()}",
                    rule_id=rule.id,
                    rule_code=rule.rule_code,
                    rule_version=rule.current_version,
                    primary_entity_type=etype,
                    primary_entity_id=eid,
                    match_fingerprint=fp,
                    severity=rule.severity,
                    confidence=round(
                        min(0.96, rule.base_confidence + 0.04 * (len(unique_roots) - 1)), 3
                    ),
                    independent_groups_count=len(unique_roots),
                    late_events_included=late_cnt,
                    summary=(
                        f"{rule.name} across {len(mods_present)} modules / "
                        f"{len(unique_roots)} independent evidence groups."
                    )[:255],
                    first_signal_at=_ensure_utc(in_win[0].occurred_at),
                    last_signal_at=anchor_end,
                )
                db.add(m)
                db.flush()
                for s in in_win[:40]:
                    db.add(CorrelationMatchSignal(match_id=m.id, signal_id=s.id))
                matches_created += 1
                rule_matches += 1
            else:
                # Late-arriving or updated signal updates existing match instead of duplicating!
                existing_m.last_signal_at = max(_ensure_utc(existing_m.last_signal_at), anchor_end)
                existing_m.independent_groups_count = max(
                    existing_m.independent_groups_count, len(unique_roots)
                )
                existing_m.late_events_included += late_cnt
                existing_sigs = {
                    x.signal_id
                    for x in db.execute(
                        select(CorrelationMatchSignal).where(
                            CorrelationMatchSignal.match_id == existing_m.id
                        )
                    )
                    .scalars()
                    .all()
                }
                for s in in_win[:40]:
                    if s.id not in existing_sigs:
                        db.add(CorrelationMatchSignal(match_id=existing_m.id, signal_id=s.id))

        db.add(
            CorrelationRuleExecution(
                rule_id=rule.id,
                signals_evaluated=len(all_signals),
                matches_produced=rule_matches,
                duration_ms=round((time.perf_counter() - r_t0) * 1000.0, 2),
            )
        )

    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    chk.last_watermark_at = now
    chk.signals_processed_total += sync_res["signals_ingested"]
    chk.last_job_code = job_code
    chk.status = "HEALTHY"

    job = CorrelationJob(
        job_code=job_code,
        job_type=job_type,
        status="COMPLETED",
        signals_ingested=sync_res["signals_ingested"],
        matches_created=matches_created,
        investigations_created_or_updated=0,
        duration_ms=dur_ms,
    )
    db.add(job)
    db.flush()

    return {
        "job_code": job_code,
        "status": "COMPLETED",
        "signals_ingested": sync_res["signals_ingested"],
        "signals_deduplicated": sync_res["signals_deduplicated"],
        "entity_links_created": sync_res["entity_links_created"],
        "total_active_signals": len(all_signals),
        "matches_created": matches_created,
        "late_events_processed": late_included_total,
        "duration_ms": dur_ms,
        "checkpoint_watermark": now.isoformat(),
    }
