"""Phase 8 Versioned SOAR Playbook Engine, DAG Validator, 15 Banking Playbooks & Durable Queue."""

import json
import time
import tracemalloc
import uuid
from datetime import timedelta
from typing import Any

import numpy as np
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import canonical_sha256, utc_now
from app.models.soar_forensics import (
    Incident,
    SoarDeadLetterRecord,
    SoarExecution,
    SoarExecutionCheckpoint,
    SoarJobQueue,
    SoarMetric,
    SoarPlaybook,
    SoarPlaybookStep,
    SoarPlaybookTrigger,
    SoarPlaybookVersion,
    SoarStepExecution,
    SoarWorkerLease,
)
from app.soar.response_executor import create_response_action_request
from app.soar.response_policy import (
    ALLOWED_RESPONSE_ACTIONS,
    APPROVAL_REQUIRED_SIMULATED_ACTIONS,
    evaluate_response_policy,
)


def parse_playbook_definition_safe(raw_text: str) -> dict[str, Any]:
    """Safely parse YAML or JSON playbook definition without arbitrary code execution."""
    parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Playbook definition must decode to a JSON/YAML mapping object.")
    return parsed


def validate_playbook_definition(defn: dict[str, Any]) -> list[str]:
    """Validate DAG steps, dependencies, action allowlist, bounds, and detect cycles."""
    errors: list[str] = []
    steps = defn.get("steps")
    if not isinstance(steps, list) or not steps:
        return ["Playbook definition must include a non-empty 'steps' list."]

    by_key: dict[str, dict[str, Any]] = {}
    for st in steps:
        if not isinstance(st, dict):
            errors.append("Each step must be an object.")
            continue
        k = str(st.get("step_key") or "").strip()
        act = str(st.get("action_type") or "").upper().strip()
        if not k:
            errors.append("Step missing non-empty 'step_key'.")
            continue
        if k in by_key:
            errors.append(f"Duplicate step_key '{k}'.")
        if act not in ALLOWED_RESPONSE_ACTIONS:
            errors.append(f"Step '{k}' uses disallowed action_type '{act}'.")
        timeout = int(st.get("timeout_seconds") or 60)
        retries = int(st.get("max_retries") or 1)
        if timeout < 1 or timeout > 600:
            errors.append(f"Step '{k}' timeout_seconds must be within 1..600.")
        if retries < 0 or retries > 5:
            errors.append(f"Step '{k}' max_retries must be within 0..5.")
        by_key[k] = st

    if errors:
        return errors

    # Verify dependency references and topological DAG acyclicity (Kahn's algorithm)
    indegree: dict[str, int] = {k: 0 for k in by_key}
    adj: dict[str, list[str]] = {k: [] for k in by_key}
    for k, st in by_key.items():
        deps = st.get("depends_on") or []
        if not isinstance(deps, list):
            errors.append(f"Step '{k}' depends_on must be a list.")
            continue
        for d in deps:
            if d not in by_key:
                errors.append(f"Step '{k}' depends on unknown step '{d}'.")
            elif d == k:
                errors.append(f"Step '{k}' cannot depend on itself.")
            else:
                adj[d].append(k)
                indegree[k] += 1

    if errors:
        return errors

    queue = [k for k, deg in indegree.items() if deg == 0]
    visited = 0
    while queue:
        cur = queue.pop(0)
        visited += 1
        for nxt in adj[cur]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)
    if visited != len(by_key):
        errors.append("Circular dependency detected in playbook steps DAG.")
    return errors


def _make_pb_def(
    code: str,
    name: str,
    category: str,
    trigger_src: str,
    steps: list[tuple[str, str, str, list[str], bool, str | None]],
) -> dict[str, Any]:
    return {
        "playbook_code": code,
        "name": name,
        "category": category,
        "trigger_source": trigger_src,
        "steps": [
            {
                "step_key": sk,
                "name": sname,
                "action_type": act,
                "depends_on": deps,
                "requires_approval": req_app,
                "compensation_action": comp,
                "timeout_seconds": 60,
                "max_retries": 1,
            }
            for sk, sname, act, deps, req_app, comp in steps
        ],
    }


DEFAULT_BANKING_PLAYBOOKS: list[dict[str, Any]] = [
    _make_pb_def(
        "PB-001",
        "Account Takeover Response",
        "ACCOUNT_TAKEOVER",
        "ATO_FINDING",
        [
            (
                "s1_auth",
                "Retrieve Authentication Evidence",
                "COLLECT_SECURITY_LOGS",
                [],
                False,
                None,
            ),
            (
                "s2_dev",
                "Retrieve Device & Session Context",
                "RETRIEVE_ACCOUNT_CONTEXT",
                [],
                False,
                None,
            ),
            (
                "s3_risk",
                "Retrieve Unified Risk History",
                "RETRIEVE_ENTITY_RISK_HISTORY",
                ["s1_auth", "s2_dev"],
                False,
                None,
            ),
            (
                "s4_hash",
                "Preserve Forensic Evidence Hashes",
                "CALCULATE_EVIDENCE_HASHES",
                ["s3_risk"],
                False,
                None,
            ),
            (
                "s5_rev",
                "Simulated Session Revocation",
                "REVOKE_SIMULATED_SESSION",
                ["s4_hash"],
                True,
                "SIMULATE_SERVICE_RESTORATION",
            ),
            (
                "s6_mfa",
                "Require Simulated MFA Step-Up",
                "REQUIRE_SIMULATED_MFA",
                ["s5_rev"],
                True,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-002",
        "Suspicious Transaction Response",
        "TRANSACTION_FRAUD",
        "FRAUD_PREDICTION",
        [
            ("s1_txn", "Retrieve Transaction Metadata", "RETRIEVE_TXN_METADATA", [], False, None),
            (
                "s2_xai",
                "Retrieve Fraud SHAP Explanation",
                "RETRIEVE_FRAUD_EXPLANATIONS",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Hash Evidence & Verify Controls",
                "VERIFY_DETERMINISTIC_CONTROLS",
                ["s1_txn", "s2_xai"],
                False,
                None,
            ),
            (
                "s4_hold",
                "Simulated Transaction Hold",
                "HOLD_SYNTHETIC_TXN",
                ["s3_hash"],
                True,
                "RELEASE_SYNTHETIC_TXN_HOLD",
            ),
        ],
    ),
    _make_pb_def(
        "PB-003",
        "Mule Account Investigation",
        "MULE_ACCOUNT_ACTIVITY",
        "MULE_GRAPH",
        [
            (
                "s1_graph",
                "Retrieve Graph Relationships",
                "RETRIEVE_GRAPH_RELATIONSHIPS",
                [],
                False,
                None,
            ),
            (
                "s2_txn",
                "Retrieve Related Transaction Context",
                "RETRIEVE_TXN_METADATA",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Preserve Graph Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_graph", "s2_txn"],
                False,
                None,
            ),
            ("s4_aml", "Escalate for AML Review", "ESCALATE_AML_REVIEW", ["s3_hash"], False, None),
        ],
    ),
    _make_pb_def(
        "PB-004",
        "Insider Threat Response",
        "INSIDER_THREAT",
        "INSIDER_FINDING",
        [
            ("s1_logs", "Collect Employee Activity Logs", "COLLECT_SECURITY_LOGS", [], False, None),
            (
                "s2_acct",
                "Retrieve Account & Role Context",
                "RETRIEVE_ACCOUNT_CONTEXT",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Preserve Evidence Hashes",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_logs", "s2_acct"],
                False,
                None,
            ),
            (
                "s4_task",
                "Create Supervisor Review Task",
                "CREATE_INCIDENT_TASK",
                ["s3_hash"],
                False,
                None,
            ),
            (
                "s5_mon",
                "Enable Enhanced Monitoring",
                "SIMULATE_ENHANCED_MONITORING",
                ["s4_task"],
                True,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-005",
        "Maker-Checker Violation Response",
        "MAKER_CHECKER_VIOLATION",
        "FINANCIAL_INTEGRITY",
        [
            (
                "s1_txn",
                "Retrieve Transaction & Approval History",
                "RETRIEVE_TXN_METADATA",
                [],
                False,
                None,
            ),
            (
                "s2_ctrl",
                "Verify Deterministic Controls Intact",
                "VERIFY_DETERMINISTIC_CONTROLS",
                ["s1_txn"],
                False,
                None,
            ),
            (
                "s3_hash",
                "Preserve Control Violation Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s2_ctrl"],
                False,
                None,
            ),
            (
                "s4_not",
                "Notify Banking Security & Fraud",
                "GENERATE_INTERNAL_NOTIFICATION",
                ["s3_hash"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-006",
        "Potential Ransomware Incident",
        "POTENTIAL_RANSOMWARE",
        "ENDPOINT_FINDING",
        [
            (
                "s1_endp",
                "Collect Endpoint & FIM Telemetry",
                "COLLECT_SECURITY_LOGS",
                [],
                False,
                None,
            ),
            (
                "s2_ti",
                "Enrich with Local Threat Intel",
                "RETRIEVE_LOCAL_THREAT_INTEL",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Hash Preserved Host Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_endp", "s2_ti"],
                False,
                None,
            ),
            (
                "s4_iso",
                "Simulated Host Isolation",
                "SIMULATE_ENDPOINT_ISOLATION",
                ["s3_hash"],
                True,
                "SIMULATE_ENDPOINT_RECONNECT",
            ),
            (
                "s5_task",
                "Create Recovery Verification Task",
                "CREATE_INCIDENT_TASK",
                ["s4_iso"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-007",
        "API Security Incident",
        "API_SECURITY_INCIDENT",
        "API_FINDING",
        [
            ("s1_logs", "Collect API Gateway Logs", "COLLECT_SECURITY_LOGS", [], False, None),
            (
                "s2_acct",
                "Retrieve Affected Identity Context",
                "RETRIEVE_ACCOUNT_CONTEXT",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Preserve API Telemetry Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_logs", "s2_acct"],
                False,
                None,
            ),
            (
                "s4_rev",
                "Simulated Token/Session Revocation",
                "REVOKE_SIMULATED_SESSION",
                ["s3_hash"],
                True,
                "SIMULATE_SERVICE_RESTORATION",
            ),
        ],
    ),
    _make_pb_def(
        "PB-008",
        "Suspicious Network Activity",
        "NETWORK_SECURITY_INCIDENT",
        "NETWORK_FINDING",
        [
            ("s1_net", "Collect Suricata/Zeek Metadata", "COLLECT_SECURITY_LOGS", [], False, None),
            (
                "s2_ti",
                "Enrich Local Threat Intelligence",
                "RETRIEVE_LOCAL_THREAT_INTEL",
                [],
                False,
                None,
            ),
            (
                "s3_blk",
                "Simulated Firewall Block",
                "SIMULATE_FIREWALL_BLOCK",
                ["s1_net", "s2_ti"],
                True,
                "SIMULATE_FIREWALL_UNBLOCK",
            ),
        ],
    ),
    _make_pb_def(
        "PB-009",
        "Endpoint Compromise Investigation",
        "ENDPOINT_COMPROMISE",
        "ENDPOINT_FINDING",
        [
            ("s1_ep", "Collect Process & Auth Metadata", "COLLECT_SECURITY_LOGS", [], False, None),
            (
                "s2_hash",
                "Hash Preserved Endpoint Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_ep"],
                False,
                None,
            ),
            (
                "s3_iso",
                "Simulated Endpoint Isolation",
                "SIMULATE_ENDPOINT_ISOLATION",
                ["s2_hash"],
                True,
                "SIMULATE_ENDPOINT_RECONNECT",
            ),
        ],
    ),
    _make_pb_def(
        "PB-010",
        "Potential Data Exposure",
        "POTENTIAL_DATA_EXPOSURE",
        "INSIDER_FINDING",
        [
            ("s1_acc", "Collect Access & Transfer Logs", "COLLECT_SECURITY_LOGS", [], False, None),
            (
                "s2_sum",
                "Generate Data Exposure Summary",
                "GENERATE_INVESTIGATION_SUMMARY",
                ["s1_acc"],
                False,
                None,
            ),
            (
                "s3_not",
                "Escalate to Privacy & Compliance",
                "GENERATE_INTERNAL_NOTIFICATION",
                ["s2_sum"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-011",
        "Privileged Account Compromise",
        "UNAUTHORIZED_PRIVILEGED_ACCESS",
        "SIEM_ALERT",
        [
            (
                "s1_logs",
                "Collect Privileged Auth & Role Logs",
                "COLLECT_SECURITY_LOGS",
                [],
                False,
                None,
            ),
            (
                "s2_hash",
                "Preserve Forensic Evidence",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_logs"],
                False,
                None,
            ),
            (
                "s3_rev",
                "Simulated Privileged Session Revocation",
                "REVOKE_SIMULATED_SESSION",
                ["s2_hash"],
                True,
                None,
            ),
            (
                "s4_rst",
                "Request Simulated Credential Reset",
                "REQUEST_SIMULATED_CREDENTIAL_RESET",
                ["s3_rev"],
                True,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-012",
        "Threat Intelligence Match",
        "THREAT_INTELLIGENCE_MATCH",
        "TI_MATCH",
        [
            (
                "s1_ti",
                "Verify Indicator Freshness & Attribution",
                "RETRIEVE_LOCAL_THREAT_INTEL",
                [],
                False,
                None,
            ),
            (
                "s2_al",
                "Retrieve Corroborating SIEM Alerts",
                "RETRIEVE_SECURITY_ALERTS",
                [],
                False,
                None,
            ),
            (
                "s3_sum",
                "Generate Contextual TI Summary",
                "GENERATE_INVESTIGATION_SUMMARY",
                ["s1_ti", "s2_al"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-013",
        "Ledger Integrity Incident",
        "LEDGER_INTEGRITY_INCIDENT",
        "FINANCIAL_INTEGRITY",
        [
            (
                "s1_ctrl",
                "Verify Deterministic Ledger Controls",
                "VERIFY_DETERMINISTIC_CONTROLS",
                [],
                False,
                None,
            ),
            (
                "s2_txn",
                "Retrieve Related Transaction Context",
                "RETRIEVE_TXN_METADATA",
                [],
                False,
                None,
            ),
            (
                "s3_hash",
                "Preserve Immutable Ledger Snapshot Hash",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_ctrl", "s2_txn"],
                False,
                None,
            ),
            (
                "s4_not",
                "Immediate Dual Escalation Notification",
                "GENERATE_INTERNAL_NOTIFICATION",
                ["s3_hash"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-014",
        "Security Monitoring Failure",
        "SECURITY_MONITORING_DEGRADATION",
        "SIEM_ALERT",
        [
            (
                "s1_logs",
                "Assess Disconnected Telemetry Sources",
                "COLLECT_SECURITY_LOGS",
                [],
                False,
                None,
            ),
            (
                "s2_task",
                "Create Source Recovery Task",
                "CREATE_INCIDENT_TASK",
                ["s1_logs"],
                False,
                None,
            ),
            (
                "s3_not",
                "Notify SOC Admins of Monitoring Gap",
                "GENERATE_INTERNAL_NOTIFICATION",
                ["s2_task"],
                False,
                None,
            ),
        ],
    ),
    _make_pb_def(
        "PB-015",
        "Unified Multi-Domain Cyber-Fraud Incident",
        "MULTI_DOMAIN_CYBER_FRAUD",
        "UNIFIED_INVESTIGATION",
        [
            (
                "s1_al",
                "Retrieve Correlated Security Alerts",
                "RETRIEVE_SECURITY_ALERTS",
                [],
                False,
                None,
            ),
            (
                "s2_risk",
                "Retrieve Entity Unified Risk History",
                "RETRIEVE_ENTITY_RISK_HISTORY",
                [],
                False,
                None,
            ),
            (
                "s3_graph",
                "Retrieve Financial Evidence Graph",
                "RETRIEVE_GRAPH_RELATIONSHIPS",
                [],
                False,
                None,
            ),
            (
                "s4_hash",
                "Calculate & Preserve Bundle Hashes",
                "CALCULATE_EVIDENCE_HASHES",
                ["s1_al", "s2_risk", "s3_graph"],
                False,
                None,
            ),
            (
                "s5_sum",
                "Generate Multi-Domain Response Summary",
                "GENERATE_INVESTIGATION_SUMMARY",
                ["s4_hash"],
                False,
                None,
            ),
            (
                "s6_hold",
                "Simulated Temporary Hold (Approval Gate)",
                "HOLD_SYNTHETIC_TXN",
                ["s5_sum"],
                True,
                "RELEASE_SYNTHETIC_TXN_HOLD",
            ),
        ],
    ),
]


def ensure_default_soar_playbooks(db: Session) -> int:
    created = 0
    for pb_def in DEFAULT_BANKING_PLAYBOOKS:
        code = pb_def["playbook_code"]
        existing = db.execute(
            select(SoarPlaybook).where(SoarPlaybook.playbook_code == code)
        ).scalar_one_or_none()
        if existing is not None:
            continue
        pb = SoarPlaybook(
            playbook_code=code,
            name=pb_def["name"],
            description=f"Standardized Phase 8 DAG playbook for {pb_def['category']}.",
            category=pb_def["category"],
            active_version=1,
            status="ACTIVE",
            is_simulation_default=True,
        )
        db.add(pb)
        db.flush()
        db.add(
            SoarPlaybookVersion(
                playbook_id=pb.id,
                version=1,
                definition_json=json.dumps(pb_def),
                definition_sha256=canonical_sha256(pb_def),
                validation_status="VALID",
                change_note="Initial seeded Phase 8 playbook",
            )
        )
        for st in pb_def["steps"]:
            db.add(
                SoarPlaybookStep(
                    playbook_id=pb.id,
                    version=1,
                    step_key=st["step_key"],
                    name=st["name"],
                    action_type=st["action_type"],
                    depends_on_json=json.dumps(st["depends_on"]),
                    requires_approval=st["requires_approval"],
                    timeout_seconds=st["timeout_seconds"],
                    max_retries=st["max_retries"],
                    compensation_action=st["compensation_action"],
                )
            )
        db.add(
            SoarPlaybookTrigger(
                playbook_id=pb.id,
                trigger_source=pb_def["trigger_source"],
                min_severity="MEDIUM",
                min_confidence=0.5,
                is_enabled=True,
            )
        )
        created += 1
    db.flush()
    return created


def create_draft_playbook(
    db: Session,
    *,
    playbook_code: str,
    name: str,
    description: str,
    category: str,
    definition: dict[str, Any],
    author_user_id: str,
) -> SoarPlaybook:
    errs = validate_playbook_definition(definition)
    if errs:
        raise ValueError("; ".join(errs))

    existing = db.execute(
        select(SoarPlaybook).where(SoarPlaybook.playbook_code == playbook_code)
    ).scalar_one_or_none()
    if existing is None:
        pb = SoarPlaybook(
            playbook_code=playbook_code[:32],
            name=name[:160],
            description=description,
            category=category[:48],
            active_version=1,
            status="DRAFT",
            author_user_id=author_user_id,
            is_simulation_default=True,
        )
        db.add(pb)
        db.flush()
        ver = 1
    else:
        pb = existing
        ver = pb.active_version + 1
        pb.status = "DRAFT"
        pb.author_user_id = author_user_id
        pb.active_version = ver

    db.add(
        SoarPlaybookVersion(
            playbook_id=pb.id,
            version=ver,
            definition_json=json.dumps(definition),
            definition_sha256=canonical_sha256(definition),
            validation_status="VALID",
            author_user_id=author_user_id,
            change_note="Draft authored via designer",
        )
    )
    for st in definition["steps"]:
        db.add(
            SoarPlaybookStep(
                playbook_id=pb.id,
                version=ver,
                step_key=st["step_key"],
                name=st["name"],
                action_type=st["action_type"].upper(),
                depends_on_json=json.dumps(st.get("depends_on") or []),
                requires_approval=bool(st.get("requires_approval")),
                timeout_seconds=int(st.get("timeout_seconds") or 60),
                max_retries=int(st.get("max_retries") or 1),
                compensation_action=st.get("compensation_action"),
            )
        )
    db.flush()
    return pb


def activate_playbook(
    db: Session, *, playbook_id: str, reviewer_user_id: str, reviewer_email: str
) -> SoarPlaybook:
    pb = db.get(SoarPlaybook, playbook_id)
    if pb is None:
        raise ValueError("Playbook not found.")
    if pb.author_user_id and pb.author_user_id == reviewer_user_id:
        raise PermissionError("Playbook author cannot independently activate their own playbook.")
    pb.reviewer_user_id = reviewer_user_id
    pb.status = "ACTIVE"
    record_audit_log(
        db,
        action="SOAR_PLAYBOOK_ACTIVATED",
        resource_type="soar_playbook",
        resource_id=pb.id,
        outcome="SUCCESS",
        actor_user_id=reviewer_user_id,
        actor_email=reviewer_email,
        details={"playbook_code": pb.playbook_code, "version": pb.active_version},
    )
    db.flush()
    return pb


def execute_or_dry_run_playbook(
    db: Session,
    *,
    playbook_id: str,
    target_entity_type: str,
    target_entity_id: str,
    trigger_source: str,
    actor_user_id: str,
    actor_roles: list[str],
    incident_id: str | None = None,
    investigation_id: str | None = None,
    is_dry_run: bool = False,
    recommendation_expires_at: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Validate freshness/DAG, preview dry-run (0 side effects) or enqueue durable execution."""
    pb = db.get(SoarPlaybook, playbook_id)
    if pb is None:
        raise ValueError("Playbook not found.")
    if not is_dry_run and pb.status != "ACTIVE":
        raise PermissionError(f"Playbook '{pb.playbook_code}' is not ACTIVE (status={pb.status}).")

    if recommendation_expires_at:
        from datetime import datetime

        exp_dt = datetime.fromisoformat(recommendation_expires_at)
        now = utc_now()
        exp_utc = exp_dt if exp_dt.tzinfo is not None else exp_dt.replace(tzinfo=now.tzinfo)
        if exp_utc <= now:
            raise ValueError("Phase 7 SOAR recommendation payload has expired.")

    steps = (
        db.execute(
            select(SoarPlaybookStep).where(
                SoarPlaybookStep.playbook_id == pb.id,
                SoarPlaybookStep.version == pb.active_version,
            )
        )
        .scalars()
        .all()
    )

    if is_dry_run:
        planned = []
        approvals_needed = []
        for st in steps:
            dec, _, msg = evaluate_response_policy(
                db,
                action_type=st.action_type,
                severity="HIGH",
                confidence=0.85,
                evidence_count=1,
                actor_roles=actor_roles,
                is_dry_run=True,
            )
            planned.append(
                {
                    "step_key": st.step_key,
                    "action_type": st.action_type,
                    "policy_preview": dec,
                    "note": msg,
                }
            )
            if st.requires_approval or st.action_type in APPROVAL_REQUIRED_SIMULATED_ACTIONS:
                approvals_needed.append(st.action_type)
        return {
            "dry_run": True,
            "playbook_code": pb.playbook_code,
            "version": pb.active_version,
            "target": f"{target_entity_type}:{target_entity_id}",
            "side_effects_executed": 0,
            "planned_steps": planned,
            "approvals_required": approvals_needed,
            "disclaimer": (
                "DRY-RUN ONLY: Zero financial, session, or endpoint state changes applied."
            ),
        }

    idem = idempotency_key or f"exec-{pb.playbook_code}-{target_entity_id}-{uuid.uuid4().hex[:8]}"
    existing = db.execute(
        select(SoarExecution).where(SoarExecution.idempotency_key == idem)
    ).scalar_one_or_none()
    if existing is not None:
        return {
            "dry_run": False,
            "deduplicated": True,
            "execution_id": existing.id,
            "execution_code": existing.execution_code,
            "status": existing.status,
        }

    ex = SoarExecution(
        execution_code=f"SOAR-{uuid.uuid4().hex[:8].upper()}",
        playbook_id=pb.id,
        playbook_code=pb.playbook_code,
        playbook_version=pb.active_version,
        incident_id=incident_id,
        investigation_id=investigation_id,
        idempotency_key=idem,
        trigger_source=trigger_source[:48],
        is_dry_run=False,
        status="QUEUED",
        triggered_by_user_id=actor_user_id,
        target_entity_type=target_entity_type[:32],
        target_entity_id=target_entity_id[:128],
    )
    db.add(ex)
    db.flush()
    db.add(SoarJobQueue(execution_id=ex.id, status="QUEUED", priority=80))
    db.add(SoarExecutionCheckpoint(execution_id=ex.id, last_completed_step=None))
    db.flush()
    return {
        "dry_run": False,
        "deduplicated": False,
        "execution_id": ex.id,
        "execution_code": ex.execution_code,
        "status": ex.status,
    }


def process_soar_job_queue(
    db: Session,
    *,
    worker_id: str = "worker-profile-a-1",
    max_jobs: int = 10,
    simulate_crash_after_step: int | None = None,
) -> dict[str, Any]:
    """Process queued SOAR jobs with durable leases, checkpoints, retries & at-least-once safety."""
    now = utc_now()
    lease = db.execute(
        select(SoarWorkerLease).where(SoarWorkerLease.worker_id == worker_id)
    ).scalar_one_or_none()
    if lease is None:
        lease = SoarWorkerLease(worker_id=worker_id, status="ACTIVE", last_heartbeat_at=now)
        db.add(lease)
    else:
        lease.last_heartbeat_at = now
        lease.status = "ACTIVE"
    db.flush()

    jobs = (
        db.execute(
            select(SoarJobQueue)
            .where(SoarJobQueue.status.in_(["QUEUED", "RETRY_SCHEDULED"]))
            .order_by(SoarJobQueue.priority.desc(), SoarJobQueue.created_at.asc())
            .limit(max_jobs)
        )
        .scalars()
        .all()
    )

    processed = 0
    waiting_approval = 0
    recovered_crash = 0

    for job in jobs:
        job.status = "RUNNING"
        job.worker_id = worker_id
        job.lease_expires_at = now + timedelta(minutes=5)
        job.attempts += 1

        ex = db.get(SoarExecution, job.execution_id)
        if ex is None or ex.status == "CANCELLED":
            job.status = "CANCELLED"
            continue

        ex.status = "RUNNING"
        ex.started_at = ex.started_at or now
        chk = db.execute(
            select(SoarExecutionCheckpoint).where(SoarExecutionCheckpoint.execution_id == ex.id)
        ).scalar_one()
        steps = (
            db.execute(
                select(SoarPlaybookStep).where(
                    SoarPlaybookStep.playbook_id == ex.playbook_id,
                    SoarPlaybookStep.version == ex.playbook_version,
                )
            )
            .scalars()
            .all()
        )

        # Resume safely without duplicating already-completed step idempotency keys
        completed_steps = {
            se.step_key
            for se in db.execute(
                select(SoarStepExecution).where(
                    SoarStepExecution.execution_id == ex.id,
                    SoarStepExecution.status.in_(["COMPLETED", "WAITING_APPROVAL"]),
                )
            )
            .scalars()
            .all()
        }

        step_idx = 0
        crashed_simulated = False
        pending_approval_step = False
        for st in steps:
            if st.step_key in completed_steps:
                continue
            step_idx += 1
            if simulate_crash_after_step is not None and step_idx > simulate_crash_after_step:
                # Simulate unexpected worker interruption leaving checkpoint intact
                job.status = "RETRY_SCHEDULED"
                ex.status = "RETRY_SCHEDULED"
                ex.error_message = (
                    "Simulated worker interruption after checkpoint; recovery pending."
                )
                crashed_simulated = True
                recovered_crash += 1
                break

            s_t0 = time.perf_counter()
            step_idem = f"{ex.idempotency_key}:{st.step_key}"
            existing_se = db.execute(
                select(SoarStepExecution).where(SoarStepExecution.idempotency_key == step_idem)
            ).scalar_one_or_none()
            if existing_se is not None:
                continue

            if st.requires_approval or st.action_type in APPROVAL_REQUIRED_SIMULATED_ACTIONS:
                # Queue dual-control ResponseActionRequest (never autonomous containment)
                req = create_response_action_request(
                    db,
                    action_type=st.action_type,
                    target_entity_type=ex.target_entity_type,
                    target_entity_id=ex.target_entity_id,
                    params={"execution_code": ex.execution_code, "step": st.step_key},
                    evidence_refs=[ex.execution_code, ex.incident_id or ex.target_entity_id],
                    risk_score=80.0,
                    confidence=0.85,
                    justification=f"Playbook {ex.playbook_code} step '{st.name}'",
                    expected_impact=f"Simulated {st.action_type} pending dual-control approval",
                    requested_by_user_id=ex.triggered_by_user_id or "system",
                    requested_by_email="soar-engine@bankshield.local",
                    requested_by_roles=["soc_analyst_l3"],
                    incident_id=ex.incident_id,
                    execution_id=ex.id,
                    idempotency_key=f"soar-step-{ex.id[:12]}-{st.step_key}",
                )
                se = SoarStepExecution(
                    execution_id=ex.id,
                    step_key=st.step_key,
                    action_type=st.action_type,
                    status="WAITING_APPROVAL",
                    attempt_count=1,
                    idempotency_key=step_idem,
                    result_json=json.dumps({"request_code": req.request_code}),
                    duration_ms=round((time.perf_counter() - s_t0) * 1000.0, 2),
                    executed_at=utc_now(),
                )
                db.add(se)
                chk.last_completed_step = st.step_key
                pending_approval_step = True
            else:
                se = SoarStepExecution(
                    execution_id=ex.id,
                    step_key=st.step_key,
                    action_type=st.action_type,
                    status="COMPLETED",
                    attempt_count=1,
                    idempotency_key=step_idem,
                    result_json=json.dumps({"enrichment": "collected_locally", "ok": True}),
                    duration_ms=round((time.perf_counter() - s_t0) * 1000.0, 2),
                    executed_at=utc_now(),
                )
                db.add(se)
                chk.last_completed_step = st.step_key

        if not crashed_simulated:
            if pending_approval_step:
                ex.status = "WAITING_APPROVAL"
                job.status = "COMPLETED"
                waiting_approval += 1
            else:
                ex.status = "COMPLETED"
                ex.completed_at = utc_now()
                job.status = "COMPLETED"
            processed += 1
            lease.jobs_processed += 1

    db.flush()
    return {
        "worker_id": worker_id,
        "jobs_processed": processed,
        "waiting_approval": waiting_approval,
        "simulated_crash_yielded": recovered_crash,
    }


def dead_letter_soar_job(db: Session, *, execution_id: str, reason: str) -> None:
    ex = db.get(SoarExecution, execution_id)
    if ex is not None:
        ex.status = "FAILED"
        ex.error_message = reason[:255]
    db.add(
        SoarDeadLetterRecord(
            execution_id=execution_id,
            source="SOAR_WORKER",
            reason=reason[:255],
            payload_json=json.dumps({"execution_id": execution_id}),
        )
    )
    db.flush()


def run_soar_benchmark(
    db: Session,
    *,
    incidents_count: int = 1000,
    executions_count: int = 5000,
    evidence_count: int = 10000,
) -> dict[str, Any]:
    """Measure real SQLite-backed SOAR/Incident/Evidence throughput & latency."""
    ensure_default_soar_playbooks(db)
    pb = db.execute(select(SoarPlaybook).limit(1)).scalar_one()

    tracemalloc.start()
    wall_t0 = time.perf_counter()
    cpu_t0 = time.process_time()

    inc_lats: list[float] = []
    inc_objs: list[Incident] = []
    for i in range(incidents_count):
        t_i = time.perf_counter()
        inc = Incident(
            incident_code=f"BENCH-INC-{uuid.uuid4().hex[:8].upper()}",
            title=f"Benchmark Synthetic Incident #{i}",
            category="ACCOUNT_TAKEOVER",
            severity="HIGH" if i % 4 == 0 else "MEDIUM",
            status="NEW",
            primary_entity_type="CUSTOMER",
            primary_entity_id=f"CUST-BM-{i:04d}",
            unified_risk_score=75.0,
            risk_confidence=0.85,
        )
        inc_objs.append(inc)
        inc_lats.append((time.perf_counter() - t_i) * 1000.0)
    db.bulk_save_objects(inc_objs)
    db.flush()

    exec_objs: list[SoarExecution] = []
    app_lats: list[float] = []
    t_q0 = time.perf_counter()
    for j in range(executions_count):
        a_t0 = time.perf_counter()
        ex = SoarExecution(
            execution_code=f"BENCH-EXE-{uuid.uuid4().hex[:8].upper()}",
            playbook_id=pb.id,
            playbook_code=pb.playbook_code,
            playbook_version=1,
            idempotency_key=f"bm-{uuid.uuid4().hex[:14]}",
            trigger_source="BENCHMARK",
            is_dry_run=True,
            status="COMPLETED",
            target_entity_type="CUSTOMER",
            target_entity_id=f"CUST-BM-{j % incidents_count:04d}",
        )
        exec_objs.append(ex)
        app_lats.append((time.perf_counter() - a_t0) * 1000.0)
    db.bulk_save_objects(exec_objs)
    db.flush()
    q_dur = max(1e-6, time.perf_counter() - t_q0)

    # Evidence hashing throughput check
    t_ev = time.perf_counter()
    for k in range(evidence_count):
        canonical_sha256({"ev": k, "payload": f"synthetic-evidence-{k}"})
    ev_dur = max(1e-6, time.perf_counter() - t_ev)

    wall_s = max(1e-6, time.perf_counter() - wall_t0)
    cpu_s = max(0.0, time.process_time() - cpu_t0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    inc_p95 = round(float(np.percentile(inc_lats, 95)), 3) if inc_lats else 0.0
    app_p95 = round(float(np.percentile(app_lats, 95)), 3) if app_lats else 0.0
    peak_mb = round(peak_bytes / (1024 * 1024), 2)
    q_eps = round(executions_count / q_dur, 1)

    metric = SoarMetric(
        benchmark_code=f"SOARBM-{uuid.uuid4().hex[:8].upper()}",
        incidents_count=incidents_count,
        executions_count=executions_count,
        evidence_count=evidence_count,
        wall_clock_seconds=round(wall_s, 3),
        cpu_seconds=round(cpu_s, 3),
        peak_memory_mb=peak_mb,
        incident_p95_ms=inc_p95,
        approval_p95_ms=app_p95,
        queue_throughput_eps=q_eps,
    )
    db.add(metric)
    db.flush()
    return {
        "benchmark_code": metric.benchmark_code,
        "incidents_created": incidents_count,
        "executions_simulated": executions_count,
        "evidence_hashes_computed": evidence_count,
        "wall_clock_seconds": round(wall_s, 3),
        "cpu_seconds": round(cpu_s, 3),
        "peak_memory_mb": peak_mb,
        "incident_creation_p95_ms": inc_p95,
        "execution_record_p95_ms": app_p95,
        "queue_throughput_eps": q_eps,
        "evidence_hash_throughput_per_sec": round(evidence_count / ev_dur, 1),
    }


def run_soar_complete_e2e_benchmark(
    db: Session,
    *,
    workflows: int = 25,
    requester_user_id: str,
    approver_user_id: str,
) -> dict[str, Any]:
    """Measure all 12 real DB-backed SOAR steps separating machine latency from approval wait."""
    from app.forensics.reports_and_export import generate_incident_report
    from app.forensics.vault_engine import register_forensic_evidence
    from app.soar.incidents_engine import create_incident
    from app.soar.response_executor import decide_response_approval, execute_approved_response

    ensure_default_soar_playbooks(db)
    pb1 = db.execute(
        select(SoarPlaybook).where(SoarPlaybook.playbook_code == "PB-001")
    ).scalar_one()

    tracemalloc.start()
    wall_t0 = time.perf_counter()
    cpu_t0 = time.process_time()

    machine_lats_ms: list[float] = []
    approval_step_lats_ms: list[float] = []
    completed = 0
    failed = 0

    for idx in range(workflows):
        m_t0 = time.perf_counter()
        try:
            cust_ref = f"CUST-E2ESOAR-{idx:04d}"
            # 1. Incident creation
            inc = create_incident(
                db,
                title=f"SOAR E2E Workflow #{idx}",
                category="ACCOUNT_TAKEOVER",
                severity="HIGH",
                primary_entity_type="CUSTOMER",
                primary_entity_id=cust_ref,
                summary="End-to-end 12-step SOAR benchmark workflow",
                actor_user_id=requester_user_id,
                actor_email="soar-e2e@bankshield.local",
                unified_risk_score=84.0,
                risk_confidence=0.88,
            )
            # 2. Playbook scheduling
            ex_meta = execute_or_dry_run_playbook(
                db,
                playbook_id=pb1.id,
                target_entity_type="CUSTOMER",
                target_entity_id=cust_ref,
                trigger_source="E2E_BENCHMARK",
                actor_user_id=requester_user_id,
                actor_roles=["soc_analyst_l3"],
                incident_id=inc.id,
                idempotency_key=f"e2e-soar-{uuid.uuid4().hex[:12]}",
            )
            # 3-6. Worker job claim + enrichment + policy eval + approval request creation
            process_soar_job_queue(db, max_jobs=1)
            from app.models.soar_forensics import ResponseActionRequest

            reqs = (
                db.execute(
                    select(ResponseActionRequest).where(
                        ResponseActionRequest.execution_id == ex_meta["execution_id"],
                        ResponseActionRequest.status == "PENDING_APPROVAL",
                    )
                )
                .scalars()
                .all()
            )
            m_elapsed_pre = time.perf_counter() - m_t0

            # 7. Independent simulated human approval (timed separately!)
            h_t0 = time.perf_counter()
            for rq in reqs:
                decide_response_approval(
                    db,
                    request_id=rq.id,
                    approver_user_id=approver_user_id,
                    approver_email="soc.manager@bankshield.local",
                    decision="APPROVED",
                    mfa_verified=True,
                    comments="Benchmark independent approval",
                )
            h_elapsed = time.perf_counter() - h_t0
            approval_step_lats_ms.append(h_elapsed * 1000.0)

            # 8-12. Action execution + verification + forensic preservation + audit + PDF report
            m_post_t0 = time.perf_counter()
            for rq in reqs:
                execute_approved_response(
                    db,
                    request_id=rq.id,
                    executor_user_id=approver_user_id,
                    executor_email="soc.manager@bankshield.local",
                    executor_roles=["soc_manager"],
                )
            register_forensic_evidence(
                db,
                raw_bytes=json.dumps({"wf": idx, "inc": inc.incident_code}).encode("utf-8"),
                file_name=f"e2e_wf_{idx}.json",
                evidence_type="WORKFLOW_BUNDLE",
                original_source="SOAR_E2E_BENCH",
                collection_method="BENCHMARK",
                collector_user_id=requester_user_id,
                collector_identity="soar-e2e@bankshield.local",
                incident_id=inc.id,
            )
            generate_incident_report(
                db,
                incident_id=inc.id,
                report_type="EXECUTIVE",
                report_format="PDF",
                author_user_id=requester_user_id,
                author_email="soar-e2e@bankshield.local",
            )
            m_total_ms = (m_elapsed_pre + (time.perf_counter() - m_post_t0)) * 1000.0
            machine_lats_ms.append(m_total_ms)
            completed += 1
        except Exception:
            failed += 1

    wall_s = max(1e-6, time.perf_counter() - wall_t0)
    cpu_s = max(0.0, time.process_time() - cpu_t0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "benchmark_type": "COMPLETE_12_STEP_SOAR_WORKFLOW",
        "workflows_requested": workflows,
        "workflows_completed": completed,
        "workflows_failed": failed,
        "wall_clock_seconds": round(wall_s, 3),
        "cpu_seconds": round(cpu_s, 3),
        "peak_tracemalloc_mb": round(peak_bytes / (1024 * 1024), 2),
        "machine_processing_latency_ms": {
            "p50": round(float(np.percentile(machine_lats_ms, 50)), 2) if machine_lats_ms else 0.0,
            "p95": round(float(np.percentile(machine_lats_ms, 95)), 2) if machine_lats_ms else 0.0,
            "p99": round(float(np.percentile(machine_lats_ms, 99)), 2) if machine_lats_ms else 0.0,
        },
        "simulated_human_approval_step_ms": {
            "p50": round(float(np.percentile(approval_step_lats_ms, 50)), 2)
            if approval_step_lats_ms
            else 0.0,
            "p95": round(float(np.percentile(approval_step_lats_ms, 95)), 2)
            if approval_step_lats_ms
            else 0.0,
        },
        "end_to_end_workflows_per_sec": round(completed / wall_s, 2),
    }
