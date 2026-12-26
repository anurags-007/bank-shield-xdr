"""Phase 6 Unified Entity Risk Engine, Explainability, 42 New Detection Rules & MITRE."""

import json
from datetime import timedelta
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import utc_now
from app.models.security_analytics import (
    ApiSecurityFinding,
    AtoAssessment,
    BehaviouralAnomaly,
    EndpointSecurityFinding,
    EntityRiskPolicy,
    EntityRiskPolicyVersion,
    EntityRiskScore,
    InsiderThreatFinding,
    NetworkSecurityFinding,
    SecurityEntityProfile,
    ThreatIndicatorMatch,
)
from app.models.siem import (
    DetectionRule,
    DetectionRuleVersion,
    MitreTactic,
    MitreTechnique,
    RuleMitreMapping,
)

DEFAULT_ENTITY_RISK_WEIGHTS: dict[str, float] = {
    "ato": 0.22,
    "ueba": 0.18,
    "insider": 0.18,
    "api": 0.12,
    "network": 0.12,
    "endpoint": 0.10,
    "threat_intel": 0.08,
}

DEFAULT_ENTITY_RISK_THRESHOLDS: dict[str, int] = {
    "low_max": 29,
    "medium_max": 59,
    "high_max": 79,
    "critical_min": 80,
}

PHASE6_MITRE_EXTENSIONS: list[tuple[str, str | None, str, str, str]] = [
    (
        "T1059",
        None,
        "TA0002",
        "Command and Scripting Interpreter",
        "Abuse of OS shells/interpreters.",
    ),
    ("T1059.001", "T1059", "TA0002", "PowerShell", "Malicious or obfuscated PowerShell execution."),
    ("T1003", None, "TA0006", "OS Credential Dumping", "Dumping secrets/LSASS memory."),
    ("T1053", None, "TA0003", "Scheduled Task/Job", "Persistence via scheduled tasks or cron."),
    ("T1021", None, "TA0008", "Remote Services", "Lateral movement over SMB, RDP, SSH, WinRM."),
    ("T1048", None, "TA0010", "Exfiltration Over Alternative Protocol", "Outbound exfiltration."),
    ("T1055", None, "TA0004", "Process Injection", "Code execution within another process."),
    ("T1090", None, "TA0011", "Proxy", "Using external/multi-hop proxies for C2 traffic."),
    ("T1105", None, "TA0011", "Ingress Tool Transfer", "Pulling remote tools/payloads to host."),
    ("T1204", None, "TA0002", "User Execution", "Malicious payload hash executed on host."),
    (
        "T1219",
        None,
        "TA0011",
        "Remote Access Software",
        "Unauthorized remote administration tools.",
    ),
    ("T1565", None, "TA0040", "Data Manipulation", "Tampering with critical configs/binaries."),
]

# 42 NEW Non-Duplicate Phase 6 Detection Rules (total = 84 rules alongside Phase 3's 42!)
PHASE6_RULES_SPEC: list[tuple[Any, ...]] = [
    # ATO Rules (10)
    (
        "BS6-ATO-001",
        "ATO Elevated Composite Score Trigger",
        "HIGH",
        "AUTH",
        ["banking_app", "auth_log"],
        {"field": "event_type", "op": "equals", "value": "ATO_RISK_ELEVATED"},
        300,
        1,
        ["customer_id"],
        ["T1078"],
        True,
        True,
    ),
    (
        "BS6-ATO-002",
        "Impossible Travel Geo Jump Pattern",
        "HIGH",
        "AUTH",
        ["banking_app", "auth_log"],
        {"field": "metadata.impossible_travel", "op": "equals", "value": True},
        600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-ATO-003",
        "MFA Disabled After Login Failure",
        "CRITICAL",
        "AUTH",
        ["banking_app", "auth_log"],
        {"field": "event_type", "op": "equals", "value": "AUTH_MFA_DISABLED"},
        900,
        1,
        ["customer_id"],
        ["T1098"],
        True,
        True,
    ),
    (
        "BS6-ATO-004",
        "New Beneficiary Immediately After Device Add",
        "HIGH",
        "BANKING",
        ["banking_app"],
        {"field": "event_type", "op": "equals", "value": "ATO_BENEFICIARY_POST_ANOMALY"},
        1800,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-ATO-005",
        "Concurrent Multi-Geo Session Overlap",
        "MEDIUM",
        "AUTH",
        ["auth_log"],
        {"field": "event_type", "op": "equals", "value": "SESSION_CONCURRENT_GEO"},
        900,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-ATO-006",
        "Repeated MFA TOTP Failure Burst",
        "HIGH",
        "AUTH",
        ["auth_log"],
        {"field": "event_type", "op": "equals", "value": "AUTH_MFA_FAILED"},
        300,
        3,
        ["customer_id"],
        ["T1110"],
        False,
        True,
    ),
    (
        "BS6-ATO-007",
        "Dormant Account Sudden Web Login",
        "MEDIUM",
        "AUTH",
        ["auth_log"],
        {"field": "event_type", "op": "equals", "value": "DORMANT_ACCOUNT_AUTH"},
        3600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-ATO-008",
        "Session Replay Or Stale Token Reuse",
        "CRITICAL",
        "AUTH",
        ["auth_log"],
        {"field": "event_type", "op": "equals", "value": "AUTH_TOKEN_REPLAY"},
        300,
        1,
        ["ip_address"],
        ["T1078"],
        True,
        True,
    ),
    (
        "BS6-ATO-009",
        "Auth From Threat-Intel Flagged Infrastructure",
        "CRITICAL",
        "AUTH",
        ["auth_log"],
        {
            "all_of": [
                {"field": "category", "op": "equals", "value": "AUTH"},
                {"field": "metadata.ti_matched", "op": "equals", "value": True},
            ]
        },
        300,
        1,
        ["ip_address"],
        ["T1078"],
        True,
        True,
    ),
    (
        "BS6-ATO-010",
        "Unusual Password Reset Followed By Transfer",
        "HIGH",
        "BANKING",
        ["banking_app"],
        {"field": "event_type", "op": "equals", "value": "PASSWORD_RESET_PRE_TRANSFER"},
        1800,
        1,
        ["customer_id"],
        ["T1098"],
        False,
        True,
    ),
    # UEBA Rules (6)
    (
        "BS6-UEBA-001",
        "UEBA Robust MAD Z-Score Outlier",
        "HIGH",
        "UEBA",
        ["banking_app"],
        {"field": "event_type", "op": "equals", "value": "UEBA_MAD_OUTLIER"},
        3600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-UEBA-002",
        "UEBA Peer-Group Deviation Spike",
        "HIGH",
        "UEBA",
        ["employee_activity"],
        {"field": "event_type", "op": "equals", "value": "UEBA_PEER_DEVIATION"},
        3600,
        1,
        ["actor_email"],
        ["T1078.003"],
        False,
        True,
    ),
    (
        "BS6-UEBA-003",
        "UEBA EWMA Drift Shift Detected",
        "MEDIUM",
        "UEBA",
        ["banking_app"],
        {"field": "event_type", "op": "equals", "value": "UEBA_EWMA_DRIFT"},
        3600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-UEBA-004",
        "UEBA Isolation Forest Experimental Outlier",
        "MEDIUM",
        "UEBA",
        ["banking_app"],
        {"field": "event_type", "op": "equals", "value": "UEBA_ISO_OUTLIER"},
        3600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-UEBA-005",
        "UEBA Unusual Banking Channel Transition",
        "MEDIUM",
        "UEBA",
        ["transaction_engine"],
        {"field": "event_type", "op": "equals", "value": "UEBA_CHANNEL_SHIFT"},
        3600,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
    ),
    (
        "BS6-UEBA-006",
        "UEBA Employee After-Hours Spike",
        "HIGH",
        "UEBA",
        ["employee_activity"],
        {"field": "event_type", "op": "equals", "value": "UEBA_AFTER_HOURS_EMP"},
        3600,
        1,
        ["actor_email"],
        ["T1078.003"],
        False,
        True,
    ),
    # Insider Threat Rules (8)
    (
        "BS6-INS-001",
        "Insider Elevated Employee Risk Score",
        "HIGH",
        "INSIDER",
        ["employee_activity"],
        {"field": "event_type", "op": "equals", "value": "INSIDER_RISK_ELEVATED"},
        1800,
        1,
        ["actor_email"],
        ["T1078.003"],
        True,
        True,
    ),
    (
        "BS6-INS-002",
        "Insider Bulk Customer Record Access",
        "HIGH",
        "INSIDER",
        ["employee_activity"],
        {"field": "event_type", "op": "equals", "value": "BULK_CUSTOMER_ACCESS"},
        900,
        1,
        ["actor_email"],
        ["T1567"],
        False,
        True,
    ),
    (
        "BS6-INS-003",
        "Insider Off-Hours Database Export",
        "CRITICAL",
        "INSIDER",
        ["admin_audit"],
        {"field": "event_type", "op": "equals", "value": "INSIDER_DATA_EXPORT"},
        900,
        1,
        ["actor_email"],
        ["T1567"],
        True,
        True,
    ),
    (
        "BS6-INS-004",
        "Insider Cross-Department Record Access",
        "MEDIUM",
        "INSIDER",
        ["employee_activity"],
        {"field": "event_type", "op": "equals", "value": "CROSS_DEPT_ACCESS"},
        1800,
        2,
        ["actor_email"],
        ["T1087"],
        False,
        True,
    ),
    (
        "BS6-INS-005",
        "Insider Privileged Role Assignment Attempt",
        "CRITICAL",
        "INSIDER",
        ["admin_audit"],
        {"field": "event_type", "op": "equals", "value": "UNAUTHORIZED_ROLE_CHANGE"},
        300,
        1,
        ["actor_email"],
        ["T1098"],
        True,
        True,
    ),
    (
        "BS6-INS-006",
        "Insider Detection Rule Disable Attempt",
        "CRITICAL",
        "INSIDER",
        ["admin_audit"],
        {"field": "event_type", "op": "equals", "value": "RULE_TAMPER_ATTEMPT"},
        300,
        1,
        ["actor_email"],
        ["T1562"],
        True,
        True,
    ),
    (
        "BS6-INS-007",
        "Insider Multiple RBAC Denials",
        "HIGH",
        "INSIDER",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "RBAC_ACCESS_DENIED"},
        600,
        4,
        ["actor_email"],
        ["T1078.003"],
        False,
        True,
    ),
    (
        "BS6-INS-008",
        "Insider Approval Velocity Surge",
        "HIGH",
        "INSIDER",
        ["maker_checker"],
        {"field": "event_type", "op": "equals", "value": "HIGH_APPROVAL_VELOCITY"},
        1800,
        1,
        ["actor_email"],
        ["T1078.003"],
        False,
        True,
    ),
    # API Security Rules (6)
    (
        "BS6-API-001",
        "OWASP API1 BOLA Multi-ID 403 Probing",
        "HIGH",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_BOLA_PROBE"},
        300,
        1,
        ["ip_address"],
        ["T1087"],
        False,
        True,
    ),
    (
        "BS6-API-002",
        "OWASP API3 Mass-Assignment Rejection Burst",
        "MEDIUM",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_BOPLA_422_SPIKE"},
        300,
        1,
        ["ip_address"],
        ["T1190"],
        False,
        True,
    ),
    (
        "BS6-API-003",
        "OWASP API4 Rate Limit Exceeded Burst",
        "MEDIUM",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_RATE_LIMIT_EXCEEDED"},
        300,
        3,
        ["ip_address"],
        ["T1190"],
        False,
        True,
    ),
    (
        "BS6-API-004",
        "OWASP API7 SSRF Target Probe",
        "CRITICAL",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_SSRF_ATTEMPT"},
        300,
        1,
        ["ip_address"],
        ["T1190"],
        True,
        True,
    ),
    (
        "BS6-API-005",
        "OWASP API9 Legacy/Deprecated Path Probe",
        "MEDIUM",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_DEPRECATED_PROBE"},
        600,
        2,
        ["ip_address"],
        ["T1087"],
        False,
        True,
    ),
    (
        "BS6-API-006",
        "OWASP API10 Unsafe External Feed Failure",
        "HIGH",
        "API",
        ["api_gateway"],
        {"field": "event_type", "op": "equals", "value": "API_UNSAFE_CONSUMPTION"},
        600,
        1,
        ["source_name"],
        ["T1190"],
        False,
        True,
    ),
    # Network Security Rules (6)
    (
        "BS6-NET-001",
        "Suricata IDS Malware/C2 Alert",
        "CRITICAL",
        "NETWORK",
        ["suricata_eve"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_SURICATA_IDS_ALERT"},
        300,
        1,
        ["ip_address"],
        ["T1071"],
        True,
        False,
    ),
    (
        "BS6-NET-002",
        "Zeek High-Entropy DNS Tunneling/DGA",
        "HIGH",
        "NETWORK",
        ["zeek_json"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_DNS_TUNNELING"},
        600,
        1,
        ["ip_address"],
        ["T1071"],
        False,
        False,
    ),
    (
        "BS6-NET-003",
        "Network Connection to Active TI Indicator",
        "CRITICAL",
        "NETWORK",
        ["suricata_eve", "zeek_json"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_KNOWN_MALICIOUS_IP"},
        300,
        1,
        ["ip_address"],
        ["T1071"],
        True,
        False,
    ),
    (
        "BS6-NET-004",
        "Outbound Data Exfiltration Byte Spike",
        "CRITICAL",
        "NETWORK",
        ["zeek_json"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_DATA_EXFILTRATION_SPIKE"},
        600,
        1,
        ["ip_address"],
        ["T1048"],
        True,
        False,
    ),
    (
        "BS6-NET-005",
        "East-West Lateral Admin Protocol (SMB/WinRM)",
        "HIGH",
        "NETWORK",
        ["zeek_json", "suricata_eve"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_LATERAL_MOVEMENT_INDICATOR"},
        600,
        1,
        ["ip_address"],
        ["T1021"],
        False,
        False,
    ),
    (
        "BS6-NET-006",
        "Internal Port/Host Discovery Scan",
        "HIGH",
        "NETWORK",
        ["suricata_eve", "zeek_json"],
        {"field": "event_type", "op": "equals", "value": "NETWORK_PORT_SCANNING"},
        300,
        1,
        ["ip_address"],
        ["T1046"],
        False,
        False,
    ),
    # Endpoint & Vulnerability Rules (6)
    (
        "BS6-END-001",
        "Endpoint LSASS Credential Dump Signal",
        "CRITICAL",
        "ENDPOINT",
        ["windows_event_log", "wazuh_json"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_CREDENTIAL_DUMP_INDICATOR"},
        300,
        1,
        ["source_name"],
        ["T1003"],
        True,
        False,
    ),
    (
        "BS6-END-002",
        "Obfuscated/Encoded PowerShell Execution",
        "HIGH",
        "ENDPOINT",
        ["windows_event_log", "wazuh_json"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_ENCODED_POWERSHELL"},
        300,
        1,
        ["source_name"],
        ["T1059.001"],
        False,
        False,
    ),
    (
        "BS6-END-003",
        "Linux Auditd Unexpected Outbound Utility",
        "HIGH",
        "ENDPOINT",
        ["linux_auditd", "wazuh_json"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_SUSPICIOUS_SUDO_AUDIT"},
        300,
        1,
        ["source_name"],
        ["T1078.003"],
        False,
        False,
    ),
    (
        "BS6-END-004",
        "Endpoint Windows 4625/4672 Logon Privilege Anomaly",
        "HIGH",
        "ENDPOINT",
        ["windows_event_log"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_PRIV_ESC_ENDPOINT"},
        300,
        1,
        ["source_name"],
        ["T1078.003"],
        False,
        False,
    ),
    (
        "BS6-END-005",
        "Critical Security File Integrity Change",
        "HIGH",
        "ENDPOINT",
        ["wazuh_json", "linux_auditd"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_FILE_INTEGRITY_ALERT"},
        300,
        1,
        ["source_name"],
        ["T1565"],
        False,
        False,
    ),
    (
        "BS6-END-006",
        "Endpoint CISA KEV High-EPSS Vulnerability Exposure",
        "HIGH",
        "ENDPOINT",
        ["wazuh_json"],
        {"field": "event_type", "op": "equals", "value": "ENDPOINT_KEV_VULNERABILITY"},
        3600,
        1,
        ["source_name"],
        ["T1190"],
        False,
        False,
    ),
]


def ensure_phase6_mitre_and_rules(db: Session) -> dict[str, int]:
    """Add Phase 6 MITRE techniques + 42 new detection rules + default Entity Risk policy."""
    # Tactics for Execution (TA0002), Lateral Movement (TA0008), Impact (TA0040)
    extra_tactics = [
        ("TA0002", "Execution", "execution", "Running adversary-controlled code on endpoints."),
        ("TA0008", "Lateral Movement", "lateral-movement", "Moving across internal banking hosts."),
        ("TA0040", "Impact", "impact", "Manipulating integrity or availability of systems."),
    ]
    for tid, name, sname, desc in extra_tactics:
        ex = db.execute(
            select(MitreTactic).where(MitreTactic.tactic_id == tid)
        ).scalar_one_or_none()
        if ex is None:
            db.add(
                MitreTactic(
                    tactic_id=tid,
                    name=name,
                    short_name=sname,
                    description=desc,
                    attack_version="16.1",
                )
            )
    db.flush()

    tactics_by_id = {t.tactic_id: t for t in db.execute(select(MitreTactic)).scalars().all()}
    techs_added = 0
    for tech_id, parent_id, tac_id, name, desc in PHASE6_MITRE_EXTENSIONS:
        ex_t = db.execute(
            select(MitreTechnique).where(MitreTechnique.technique_id == tech_id)
        ).scalar_one_or_none()
        if ex_t is None and tac_id in tactics_by_id:
            url_id = tech_id.replace(".", "/")
            db.add(
                MitreTechnique(
                    technique_id=tech_id,
                    parent_technique_id=parent_id,
                    tactic_id=tactics_by_id[tac_id].id,
                    name=name,
                    description=desc,
                    url=f"https://attack.mitre.org/techniques/{url_id}/",
                    attack_version="16.1",
                )
            )
            techs_added += 1
    db.flush()

    tech_map = {t.technique_id: t for t in db.execute(select(MitreTechnique)).scalars().all()}
    rules_created = 0
    for spec in PHASE6_RULES_SPEC:
        code, name, sev, cat, req_srcs, conds, win_s, thresh, grp, mitre_ids, is_crit, tel_avail = (
            spec
        )
        ex_r = db.execute(
            select(DetectionRule).where(DetectionRule.rule_code == code)
        ).scalar_one_or_none()
        if ex_r is not None:
            continue
        yaml_def = yaml.safe_dump(
            {
                "id": code,
                "name": name,
                "severity": sev,
                "category": cat,
                "required_sources": req_srcs,
                "time_window_seconds": win_s,
                "threshold": thresh,
                "group_by": grp,
                "conditions": conds,
                "mitre_attack": mitre_ids,
            },
            sort_keys=False,
        )
        cond_json = json.dumps(conds, sort_keys=True)
        r = DetectionRule(
            rule_code=code,
            name=name,
            description=f"Phase 6 {cat} analytics rule: {name}.",
            rule_format="YAML",
            current_version=1,
            author="BANK-SHIELD Phase 6 Detection Engineering",
            severity=sev,
            category=cat,
            required_sources_json=json.dumps(req_srcs),
            conditions_json=cond_json,
            raw_definition=yaml_def,
            time_window_seconds=win_s,
            threshold_count=thresh,
            group_by_fields_json=json.dumps(grp),
            allowlist_json="[]",
            false_positive_notes="Corroborate with peer baseline and legitimate alternatives.",
            investigation_steps="Inspect entity profile, supporting events, and peer context.",
            is_enabled=True,
            is_critical_control=is_crit,
            telemetry_available=tel_avail,
        )
        db.add(r)
        db.flush()
        db.add(
            DetectionRuleVersion(
                rule_id=r.id,
                version=1,
                conditions_json=cond_json,
                raw_definition=yaml_def,
                change_reason="Phase 6 security analytics detection catalog",
            )
        )
        for mid in mitre_ids:
            tech = tech_map.get(mid)
            if tech is not None:
                db.add(RuleMitreMapping(rule_id=r.id, technique_id=tech.id))
        rules_created += 1

    # Default EntityRiskPolicy
    pol = db.execute(
        select(EntityRiskPolicy).where(EntityRiskPolicy.policy_name == "DEFAULT_ENTITY_RISK_V1")
    ).scalar_one_or_none()
    if pol is None:
        pol = EntityRiskPolicy(
            policy_name="DEFAULT_ENTITY_RISK_V1",
            active_version=1,
            weights_json=json.dumps(DEFAULT_ENTITY_RISK_WEIGHTS),
            thresholds_json=json.dumps(DEFAULT_ENTITY_RISK_THRESHOLDS),
            is_active=True,
        )
        db.add(pol)
        db.flush()
        db.add(
            EntityRiskPolicyVersion(
                policy_id=pol.id,
                version=1,
                weights_json=pol.weights_json,
                thresholds_json=pol.thresholds_json,
                change_reason="Initial Phase 6 unified entity risk scoring policy",
            )
        )
    db.flush()
    return {"techniques_added": techs_added, "rules_created": rules_created}


def compute_unified_entity_risk_score(
    db: Session,
    *,
    entity_profile_id: str,
    window_hours: int = 168,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    correlation_id: str = "entity-risk",
) -> dict[str, Any]:
    """Compute explainable 0-100 unified entity risk score ready for Phase 7 correlation."""
    prof = db.get(SecurityEntityProfile, entity_profile_id)
    if prof is None:
        raise ValueError(f"SecurityEntityProfile {entity_profile_id} not found.")

    pol = db.execute(
        select(EntityRiskPolicy).where(EntityRiskPolicy.is_active.is_(True))
    ).scalar_one_or_none()
    weights = json.loads(pol.weights_json) if pol else dict(DEFAULT_ENTITY_RISK_WEIGHTS)
    policy_ver = pol.active_version if pol else 1

    now = utc_now()
    since = now - timedelta(hours=max(1, min(720, window_hours)))

    ato_latest = (
        db.execute(
            select(AtoAssessment)
            .where(AtoAssessment.entity_profile_id == prof.id)
            .order_by(AtoAssessment.assessed_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    ato_val = float(ato_latest.ato_risk_score) if ato_latest else 0.0

    ueba_anoms = (
        db.execute(
            select(BehaviouralAnomaly)
            .where(
                BehaviouralAnomaly.entity_profile_id == prof.id,
                BehaviouralAnomaly.detected_at >= since,
            )
            .limit(50)
        )
        .scalars()
        .all()
    )
    ueba_val = min(100.0, max((a.anomaly_score for a in ueba_anoms), default=0.0))

    ins_findings = (
        db.execute(
            select(InsiderThreatFinding)
            .where(
                InsiderThreatFinding.entity_profile_id == prof.id,
                InsiderThreatFinding.detected_at >= since,
            )
            .limit(50)
        )
        .scalars()
        .all()
    )
    ins_val = min(100.0, sum(f.risk_contribution for f in ins_findings))

    api_cnt = int(
        db.execute(
            select(func.count())
            .select_from(ApiSecurityFinding)
            .where(ApiSecurityFinding.actor_or_ip == prof.external_id)
        ).scalar_one()
    )
    api_val = min(100.0, api_cnt * 28.0)

    net_cnt = int(
        db.execute(
            select(func.count())
            .select_from(NetworkSecurityFinding)
            .where(NetworkSecurityFinding.src_ip == prof.external_id)
        ).scalar_one()
    )
    net_val = min(100.0, net_cnt * 32.0)

    end_cnt = int(
        db.execute(
            select(func.count())
            .select_from(EndpointSecurityFinding)
            .where(EndpointSecurityFinding.hostname == prof.external_id)
        ).scalar_one()
    )
    end_val = min(100.0, end_cnt * 30.0)

    ti_cnt = int(
        db.execute(
            select(func.count())
            .select_from(ThreatIndicatorMatch)
            .where(ThreatIndicatorMatch.matched_entity_ref == prof.external_id)
        ).scalar_one()
    )
    ti_val = min(100.0, ti_cnt * 45.0)

    weighted = (
        ato_val * float(weights.get("ato", 0.22))
        + ueba_val * float(weights.get("ueba", 0.18))
        + ins_val * float(weights.get("insider", 0.18))
        + api_val * float(weights.get("api", 0.12))
        + net_val * float(weights.get("network", 0.12))
        + end_val * float(weights.get("endpoint", 0.10))
        + ti_val * float(weights.get("threat_intel", 0.08))
    )
    # Multi-domain escalation boost when >= 2 domains are active above 40
    active_domains = sum(
        1 for v in (ato_val, ueba_val, ins_val, api_val, net_val, end_val, ti_val) if v >= 40.0
    )
    if active_domains >= 2:
        weighted = min(100.0, weighted + 18.0 * (active_domains - 1))
    else:
        # Allow high single-domain score (e.g. ATO >= 80) to surface meaningfully
        peak = max(ato_val, ueba_val, ins_val, api_val, net_val, end_val, ti_val)
        weighted = max(weighted, peak * 0.65)

    final_score = round(min(100.0, weighted), 2)
    tier = (
        "CRITICAL"
        if final_score >= 80.0
        else ("HIGH" if final_score >= 60.0 else ("MEDIUM" if final_score >= 30.0 else "LOW"))
    )
    confidence = round(min(0.95, 0.40 + 0.15 * active_domains), 3)

    factors = [
        {"domain": "ATO", "component_score": round(ato_val, 2), "weight": weights.get("ato", 0.22)},
        {
            "domain": "UEBA",
            "component_score": round(ueba_val, 2),
            "weight": weights.get("ueba", 0.18),
        },
        {
            "domain": "INSIDER",
            "component_score": round(ins_val, 2),
            "weight": weights.get("insider", 0.18),
        },
        {
            "domain": "API_SECURITY",
            "component_score": round(api_val, 2),
            "weight": weights.get("api", 0.12),
        },
        {
            "domain": "NETWORK",
            "component_score": round(net_val, 2),
            "weight": weights.get("network", 0.12),
        },
        {
            "domain": "ENDPOINT",
            "component_score": round(end_val, 2),
            "weight": weights.get("endpoint", 0.10),
        },
        {
            "domain": "THREAT_INTEL",
            "component_score": round(ti_val, 2),
            "weight": weights.get("threat_intel", 0.08),
        },
    ]
    alts = [
        "VPN/travel/device-upgrade pattern on legitimate customer",
        "Authorized bulk processing or incident response activity",
    ]
    recs = (
        ["Open correlated SOC L3 review; preserve evidence for Phase 7 cyber-fraud graph."]
        if final_score >= 60.0
        else ["Continue baseline observation; no restrictive action recommended."]
    )

    score_row = EntityRiskScore(
        entity_profile_id=prof.id,
        entity_type=prof.entity_type,
        external_id=prof.external_id,
        risk_score=final_score,
        risk_tier=tier,
        confidence=confidence,
        policy_version=policy_ver,
        ato_component=round(ato_val, 2),
        ueba_component=round(ueba_val, 2),
        insider_component=round(ins_val, 2),
        api_component=round(api_val, 2),
        network_component=round(net_val, 2),
        endpoint_component=round(end_val, 2),
        threat_intel_component=round(ti_val, 2),
        contributing_factors_json=json.dumps(factors),
        evidence_refs_json=json.dumps(
            {
                "ato_assessment_id": ato_latest.id if ato_latest else None,
                "ueba_anomaly_count": len(ueba_anoms),
                "insider_finding_count": len(ins_findings),
            }
        ),
        legit_alternatives_json=json.dumps(alts),
        recommended_actions_json=json.dumps(recs),
        observation_window_hours=window_hours,
    )
    db.add(score_row)
    prof.latest_risk_score = final_score
    prof.latest_risk_tier = tier
    prof.risk_confidence = confidence
    prof.data_freshness_at = now
    db.flush()

    if actor_email:
        record_audit_log(
            db,
            action="ENTITY_RISK_ASSESSED",
            resource_type="security_entity_profile",
            resource_id=prof.id,
            outcome="SUCCESS",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"risk_score": final_score, "tier": tier, "active_domains": active_domains},
        )
    db.flush()
    return {
        "score_id": score_row.id,
        "entity_profile_id": prof.id,
        "entity_type": prof.entity_type,
        "external_id": prof.external_id,
        "risk_score": final_score,
        "risk_tier": tier,
        "confidence": confidence,
        "policy_version": policy_ver,
        "active_domains": active_domains,
        "contributing_factors": factors,
        "legitimate_alternatives": alts,
        "recommended_actions": recs,
    }
