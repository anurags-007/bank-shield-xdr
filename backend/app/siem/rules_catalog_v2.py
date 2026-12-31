"""Phase 6 Expanded Sigma/Banking Detection Catalog (16 additional rules -> 100 total)."""

from __future__ import annotations

import json
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.siem import (
    DetectionRule,
    DetectionRuleVersion,
    MitreTactic,
    MitreTechnique,
    RuleMitreMapping,
)

EXTENDED_TACTICS: list[tuple[str, str, str, str]] = [
    ("TA0002", "Execution", "execution", "Adversary code/script execution on host."),
    ("TA0040", "Impact", "impact", "Disrupting availability or manipulating critical integrity."),
]

EXTENDED_TECHNIQUES: list[tuple[str, str | None, str, str, str]] = [
    ("T1486", None, "TA0040", "Data Encrypted for Impact", "Ransomware encryption behavior."),
    ("T1490", None, "TA0040", "Inhibit System Recovery", "Deleting shadow copies or backups."),
    ("T1548", None, "TA0004", "Abuse Elevation Control Mechanism", "Bypassing UAC/sudo controls."),
    ("T1136", None, "TA0003", "Create Account", "Unauthorized creation of local/domain accounts."),
    ("T1555", None, "TA0006", "Credentials from Password Stores", "Accessing credential stores."),
    ("T1562.001", "T1562", "TA0005", "Disable or Modify Tools", "Impairing Defender/AV/auditd."),
    ("T1071.004", "T1071", "TA0011", "DNS", "High-entropy DNS tunneling or TXT exfiltration."),
    ("T1106", None, "TA0002", "Native API", "Abuse of OS/REST APIs in automated bursts."),
]

ADVANCED_RULES_SPEC: list[tuple[Any, ...]] = [
    (
        "BS-ADV-001",
        "Ransomware Shadow Copy / Recovery Deletion Attempt",
        "CRITICAL",
        "RANSOMWARE",
        ["windows_event_log", "linux_auditd", "wazuh_json"],
        {
            "any_of": [
                {"field": "event_type", "op": "equals", "value": "RANSOMWARE_RECOVERY_INHIBIT"},
                {
                    "all_of": [
                        {"field": "category", "op": "equals", "value": "ENDPOINT"},
                        {
                            "field": "summary",
                            "op": "regex",
                            "value": r"(?:vssadmin|wbadmin|bcdedit).*delete",
                        },
                    ]
                },
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1490"],
        True,
        True,
        "Authorized disaster-recovery maintenance script pruning snapshots.",
        "Isolate host, verify Volume Shadow Copies, and capture forensic memory/disk evidence.",
    ),
    (
        "BS-ADV-002",
        "Rapid File Encryption or Synthetic Ransom Note Burst",
        "CRITICAL",
        "RANSOMWARE",
        ["windows_event_log", "wazuh_json", "banking_app"],
        {
            "any_of": [
                {"field": "event_type", "op": "equals", "value": "RANSOMWARE_MASS_ENCRYPTION"},
                {"field": "summary", "op": "contains", "value": "BANKSHIELD_SIM_RANSOM_TEST"},
            ]
        },
        120,
        1,
        ["hostname"],
        ["T1486"],
        True,
        True,
        "Controlled purple-team ransomware drill.",
        "Trigger SOAR host containment playbook after verification; inspect FIM change burst.",
    ),
    (
        "BS-ADV-003",
        "Obfuscated or Encoded PowerShell Script Execution",
        "HIGH",
        "ENDPOINT",
        ["windows_event_log", "wazuh_json"],
        {
            "all_of": [
                {"field": "source_type", "op": "in", "value": ["windows_event_log", "wazuh_json"]},
                {
                    "any_of": [
                        {
                            "field": "metadata.commandline",
                            "op": "contains",
                            "value": "-EncodedCommand",
                        },
                        {
                            "field": "summary",
                            "op": "regex",
                            "value": r"(?:-enc|downloadstring|frombase64string)",
                        },
                    ]
                },
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1059.001"],
        False,
        True,
        "Signed administrative PowerShell deployment script.",
        "Decode PowerShell command arguments offline (do not execute) and inspect parent process.",
    ),
    (
        "BS-ADV-004",
        "Endpoint Defense Control Impairment (Defender/Auditd Disabled)",
        "CRITICAL",
        "DEFENSE_EVASION",
        ["windows_event_log", "linux_auditd"],
        {
            "any_of": [
                {
                    "field": "event_type",
                    "op": "in",
                    "value": ["WIN_EVENT_5001", "WIN_EVENT_5007", "SECURITY_TOOL_DISABLED"],
                },
                {"field": "summary", "op": "contains", "value": "Stop-Service WinDefend"},
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1562.001"],
        True,
        True,
        "Scheduled AV product upgrade window.",
        "Verify host security posture via /api/v1/agents/{id} and investigate actor user.",
    ),
    (
        "BS-ADV-005",
        "Credential Dumping Utility or LSASS Access Indicator",
        "CRITICAL",
        "CREDENTIAL_ACCESS",
        ["windows_event_log", "wazuh_json"],
        {
            "any_of": [
                {"field": "event_type", "op": "equals", "value": "CREDENTIAL_DUMP_INDICATOR"},
                {"field": "summary", "op": "regex", "value": r"(?:lsass|sekurlsa|procdump)"},
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1003"],
        True,
        True,
        "Authorized crash-dump collection on non-production debugging host.",
        "Rotate privileged credentials, revoke active sessions, and open critical IR case.",
    ),
    (
        "BS-ADV-006",
        "Privilege Escalation or Special Privilege Token Assignment",
        "HIGH",
        "PRIVILEGE_ESCALATION",
        ["windows_event_log", "linux_auditd", "auth_log"],
        {
            "field": "event_type",
            "op": "in",
            "value": ["WIN_EVENT_4672", "PRIV_ESC_DENIED", "PRIV_ESC_ENDPOINT"],
        },
        300,
        2,
        ["hostname"],
        ["T1548"],
        False,
        True,
        "Routine service account startup acquiring SeDebugPrivilege.",
        "Correlate with logon type and command execution around event timestamp.",
    ),
    (
        "BS-ADV-007",
        "Unauthorized Privileged Account Creation or Manipulation",
        "HIGH",
        "IAM",
        ["windows_event_log", "admin_audit", "banking_app"],
        {
            "field": "event_type",
            "op": "in",
            "value": ["WIN_EVENT_4720", "ADMIN_ROLE_CHANGED", "USER_CREATED_UNEXPECTED"],
        },
        600,
        1,
        ["actor_user_id"],
        ["T1136"],
        True,
        True,
        "Approved IAM provisioning ticket.",
        "Cross-check against Jira/change ticket and tamper-evident audit log.",
    ),
    (
        "BS-ADV-008",
        "Banking Maker-Checker Dual Control Tampering Attempt",
        "CRITICAL",
        "FRAUD_WORKFLOW",
        ["maker_checker", "transaction_engine", "banking_app"],
        {
            "field": "event_type",
            "op": "in",
            "value": [
                "UNAUTHORIZED_APPROVAL_ATTEMPT",
                "SELF_APPROVAL_BLOCKED",
                "WORKFLOW_TAMPER_ATTEMPT",
            ],
        },
        300,
        1,
        ["actor_user_id"],
        ["T1565"],
        True,
        True,
        "Operator accidentally clicked Approve on their own newly submitted batch.",
        "Review user session, transaction lineage, and verify zero ledger delta discrepancy.",
    ),
    (
        "BS-ADV-009",
        "Critical File Integrity Modification on Monitored Host",
        "CRITICAL",
        "ENDPOINT",
        ["banking_app", "windows_event_log", "linux_auditd"],
        {
            "all_of": [
                {"field": "event_type", "op": "equals", "value": "FILE_INTEGRITY_ALERT"},
                {"field": "severity", "op": "equals", "value": "CRITICAL"},
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1565"],
        True,
        True,
        "Approved configuration deployment awaiting FIM baseline sign-off.",
        "Inspect SHA-256 diff in /api/v1/fim/overview and require independent manager approval.",
    ),
    (
        "BS-ADV-010",
        "High-Entropy DNS Tunneling or TXT Exfiltration Query",
        "HIGH",
        "NETWORK",
        ["suricata_eve", "zeek_json", "dns_log"],
        {
            "any_of": [
                {"field": "event_type", "op": "equals", "value": "DNS_TUNNELING_DETECTED"},
                {
                    "all_of": [
                        {"field": "category", "op": "equals", "value": "NETWORK"},
                        {"field": "metadata.dns_entropy", "op": "gte", "value": 3.8},
                    ]
                },
            ]
        },
        300,
        2,
        ["ip_address"],
        ["T1071.004"],
        False,
        True,
        "Base32 CDN health probe or antivirus cloud lookup subdomain.",
        "Inspect FQDN entropy, TXT response lengths, and source host process.",
    ),
    (
        "BS-ADV-011",
        "Automated API Enumeration or BOLA Access Probing",
        "HIGH",
        "API_SECURITY",
        ["api_gateway", "banking_app"],
        {
            "any_of": [
                {
                    "field": "event_type",
                    "op": "in",
                    "value": ["API_BOLA_PROBE", "API_AUTHZ_DENIED_BURST"],
                },
                {
                    "all_of": [
                        {"field": "category", "op": "equals", "value": "API_SECURITY"},
                        {"field": "metadata.status_code", "op": "equals", "value": 403},
                    ]
                },
            ]
        },
        180,
        5,
        ["ip_address"],
        ["T1190"],
        False,
        True,
        "Misconfigured partner integration SDK sending stale bearer tokens.",
        "Inspect accessed /api/v1 routes and revoke offending session if BOLA scanning confirmed.",
    ),
    (
        "BS-ADV-012",
        "Unusual Bulk Outbound Data Exfiltration Transfer",
        "CRITICAL",
        "EXFILTRATION",
        ["suricata_eve", "zeek_json", "api_gateway"],
        {
            "any_of": [
                {"field": "event_type", "op": "equals", "value": "DATA_EXFILTRATION_SPIKE"},
                {"field": "metadata.bytes_out", "op": "gte", "value": 50_000_000},
            ]
        },
        600,
        1,
        ["ip_address"],
        ["T1048"],
        True,
        True,
        "Scheduled encrypted DR backup replication.",
        "Verify destination IP against allowlisted backup/partner endpoints.",
    ),
    (
        "BS-ADV-013",
        "Insider Threat Bulk Customer PII or Ledger Export",
        "HIGH",
        "INSIDER",
        ["employee_activity", "banking_app", "api_gateway"],
        {
            "field": "event_type",
            "op": "in",
            "value": ["INSIDER_BULK_EXPORT", "UNAUTHORIZED_CUSTOMER_PII_BULK_VIEW"],
        },
        600,
        1,
        ["actor_user_id"],
        ["T1078"],
        False,
        True,
        "Authorized regulatory audit extraction.",
        "Escalate to supervisor/compliance queue under privacy-minimized insider case review.",
    ),
    (
        "BS-ADV-014",
        "Account Takeover Composite Beneficiary Change & High-Risk Transfer",
        "HIGH",
        "FRAUD_INDICATOR",
        ["banking_app", "transaction_engine"],
        {
            "all_of": [
                {
                    "field": "event_type",
                    "op": "equals",
                    "value": "TRANSACTION_HELD_COOLING_BENEFICIARY",
                },
                {"field": "metadata.amount_paise", "op": "gte", "value": 10_000_000},
            ]
        },
        900,
        1,
        ["customer_id"],
        ["T1078"],
        False,
        True,
        "Verified customer onboarding new high-value corporate vendor.",
        "Correlate customer IP/device fingerprint with recent password/MFA changes.",
    ),
    (
        "BS-ADV-015",
        "Suspicious LOLBin Ingress Tool Execution (Certutil/Curl)",
        "HIGH",
        "ENDPOINT",
        ["windows_event_log", "linux_auditd", "wazuh_json"],
        {
            "all_of": [
                {"field": "category", "op": "equals", "value": "ENDPOINT"},
                {
                    "field": "summary",
                    "op": "regex",
                    "value": r"(?:certutil\s{1,4}-urlcache|bitsadmin\s{1,4}/transfer)",
                },
            ]
        },
        300,
        1,
        ["hostname"],
        ["T1105"],
        False,
        True,
        "Internal certificate CRL fetch via administrative script.",
        "Inspect destination URL in command arguments and block malicious hosts.",
    ),
    (
        "BS-ADV-016",
        "Password Store or Secret Vault Unauthorized Extraction",
        "HIGH",
        "CREDENTIAL_ACCESS",
        ["windows_event_log", "linux_auditd", "banking_app"],
        {
            "field": "event_type",
            "op": "in",
            "value": ["KEY_ACCESS_DENIED", "CREDENTIAL_STORE_DUMP_ATTEMPT"],
        },
        300,
        1,
        ["actor_user_id"],
        ["T1555"],
        True,
        True,
        "Expired deployment token probing KMS endpoint before refresh.",
        "Verify KeyAccessAuditLog records and rotate affected credentials cleanly.",
    ),
]


def ensure_extended_detection_catalog(db: Session, tech_map: dict[str, MitreTechnique]) -> int:
    """Seed extended MITRE tactics/techniques and 16 Phase 6+ Sigma/banking rules idempotently."""
    for tac_id, name, short_name, desc in EXTENDED_TACTICS:
        exists_tac = db.execute(
            select(MitreTactic).where(MitreTactic.tactic_id == tac_id)
        ).scalar_one_or_none()
        if exists_tac is None:
            db.add(
                MitreTactic(
                    tactic_id=tac_id,
                    name=name,
                    short_name=short_name,
                    description=desc,
                    attack_version="16.1",
                )
            )
    db.flush()
    tactic_rows = {t.tactic_id: t for t in db.execute(select(MitreTactic)).scalars().all()}

    for tid, parent_id, tac_id, name, desc in EXTENDED_TECHNIQUES:
        if tid not in tech_map:
            row = db.execute(
                select(MitreTechnique).where(MitreTechnique.technique_id == tid)
            ).scalar_one_or_none()
            if row is None and tac_id in tactic_rows:
                row = MitreTechnique(
                    technique_id=tid,
                    parent_technique_id=parent_id,
                    tactic_id=tactic_rows[tac_id].id,
                    name=name,
                    description=desc,
                    url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                    attack_version="16.1",
                )
                db.add(row)
                db.flush()
            if row is not None:
                tech_map[tid] = row

    created = 0
    for spec in ADVANCED_RULES_SPEC:
        (
            code,
            name,
            severity,
            category,
            req_sources,
            conditions,
            window_s,
            threshold,
            group_by,
            mitre_ids,
            is_critical,
            telemetry_avail,
            fp_notes,
            investigation,
        ) = spec
        exists_rule = db.execute(
            select(DetectionRule).where(DetectionRule.rule_code == code)
        ).scalar_one_or_none()
        if exists_rule is not None:
            continue
        yaml_def = yaml.safe_dump(
            {
                "id": code,
                "name": name,
                "severity": severity,
                "category": category,
                "required_sources": req_sources,
                "time_window_seconds": window_s,
                "threshold": threshold,
                "group_by": group_by,
                "conditions": conditions,
                "mitre_attack": mitre_ids,
            },
            sort_keys=False,
        )
        cond_json = json.dumps(conditions, sort_keys=True)
        rule = DetectionRule(
            rule_code=code,
            name=name,
            description=f"{name} — BANK-SHIELD XDR v2.1 detection engineering control.",
            rule_format="SIGMA_SUBSET",
            current_version=1,
            author="BANK-SHIELD Detection Engineering v2.1",
            severity=severity,
            category=category,
            required_sources_json=json.dumps(req_sources),
            conditions_json=cond_json,
            raw_definition=yaml_def,
            time_window_seconds=window_s,
            threshold_count=threshold,
            group_by_fields_json=json.dumps(group_by),
            allowlist_json="[]",
            false_positive_notes=fp_notes,
            investigation_steps=investigation,
            is_enabled=True,
            is_critical_control=is_critical,
            telemetry_available=telemetry_avail,
        )
        db.add(rule)
        db.flush()
        db.add(
            DetectionRuleVersion(
                rule_id=rule.id,
                version=1,
                conditions_json=cond_json,
                raw_definition=yaml_def,
                change_reason="Phase 6 expanded Sigma/banking catalog",
            )
        )
        for tid in mitre_ids:
            tech = tech_map.get(tid)
            if tech is not None:
                db.add(RuleMitreMapping(rule_id=rule.id, technique_id=tech.id))
        created += 1
    db.flush()
    return created
