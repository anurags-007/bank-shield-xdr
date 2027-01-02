"""12-Role RBAC matrix, separation of duties, and FastAPI auth dependencies."""

from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token, utc_now
from app.models.iam import Permission, Role, RolePermission, User, UserRole, UserSession

bearer_scheme = HTTPBearer(auto_error=False)

# Complete permission catalog
PERMISSIONS: dict[str, tuple[str, str, str]] = {
    "users:read": ("users", "read", "View user accounts and assigned roles"),
    "users:write": ("users", "write", "Create, lock, unlock, and manage user accounts"),
    "roles:read": ("roles", "read", "View RBAC roles and permissions"),
    "roles:assign": ("roles", "assign", "Assign or revoke roles on user accounts"),
    "audit:read": ("audit", "read", "View tamper-evident audit logs"),
    "audit:verify": ("audit", "verify", "Run cryptographic audit log chain verification"),
    "system:read": ("system", "read", "View system health and service telemetry"),
    "system:admin": ("system", "admin", "Manage platform configuration"),
    "transactions:create": ("transactions", "create", "Create simulated banking transactions"),
    "transactions:submit": ("transactions", "submit", "Submit transactions for approval"),
    "transactions:approve": (
        "transactions",
        "approve",
        "Approve pending maker-checker transactions",
    ),
    "transactions:reject": ("transactions", "reject", "Reject pending maker-checker transactions"),
    "transactions:read": ("transactions", "read", "View simulated banking transactions"),
    "transactions:risk_review": (
        "transactions",
        "risk_review",
        "Clear or hold transactions in RISK_REVIEW state",
    ),
    "transactions:reverse": (
        "transactions",
        "reverse",
        "Execute compensating reversal for executed transactions",
    ),
    "customers:read": ("customers", "read", "View synthetic banking customers"),
    "customers:write": ("customers", "write", "Register and manage synthetic customers"),
    "accounts:read": ("accounts", "read", "View synthetic bank accounts"),
    "accounts:write": ("accounts", "write", "Create, fund, activate, or suspend bank accounts"),
    "beneficiaries:read": ("beneficiaries", "read", "View registered beneficiaries"),
    "beneficiaries:write": ("beneficiaries", "write", "Register beneficiaries"),
    "beneficiaries:approve": (
        "beneficiaries",
        "approve",
        "Approve cooling-period beneficiaries",
    ),
    "ledger:read": ("ledger", "read", "Inspect immutable double-entry ledger entries"),
    "ledger:reconcile": ("ledger", "reconcile", "Execute ledger and balance reconciliation"),
    "simulation:run": ("simulation", "run", "Run reproducible synthetic banking data generator"),
    "siem:read": ("siem", "read", "View SIEM events and detection rules"),
    "siem:write": ("siem", "write", "Create, edit, and toggle detection rules"),
    "siem:ingest": ("siem", "ingest", "Ingest external/lab security events into SIEM"),
    "siem:suppress": ("siem", "suppress", "Manage alert suppressions and allowlists"),
    "integrations:read": ("integrations", "read", "View Wazuh/OpenSearch integration health"),
    "integrations:write": ("integrations", "write", "Configure and test SIEM integrations"),
    "alerts:read": ("alerts", "read", "View security alerts"),
    "alerts:triage": ("alerts", "triage", "Acknowledge, suppress, or escalate alerts"),
    "incidents:read": ("incidents", "read", "View SOC incidents"),
    "incidents:write": ("incidents", "write", "Create and investigate incidents"),
    "incidents:assign": ("incidents", "assign", "Assign incidents and create incident tasks"),
    "incidents:declare": ("incidents", "declare", "Declare security or cyber-fraud incidents"),
    "incidents:review": (
        "incidents",
        "review",
        "Conduct supervisor incident review and post-incident review approval",
    ),
    "incidents:close": ("incidents", "close", "Authorize final incident closure or reopening"),
    "soar:read": ("soar", "read", "View playbooks and execution logs"),
    "soar:approve": ("soar", "approve", "Approve sensitive SOAR response actions"),
    "soar:execute": ("soar", "execute", "Trigger SOAR playbooks and dry-run simulations"),
    "soar:cancel": ("soar", "cancel", "Cancel or retry queued SOAR playbook executions"),
    "soar:playbook_write": (
        "soar",
        "playbook_write",
        "Author and validate draft SOAR playbook definitions",
    ),
    "soar:playbook_review": (
        "soar",
        "playbook_review",
        "Perform independent peer review of SOAR playbooks",
    ),
    "soar:playbook_activate": (
        "soar",
        "playbook_activate",
        "Activate, deactivate, or roll back validated SOAR playbooks",
    ),
    "response:request": (
        "response",
        "request",
        "Submit simulated containment or recovery action requests",
    ),
    "response:approve": (
        "response",
        "approve",
        "Independently approve or reject simulated response action requests",
    ),
    "response:execute": (
        "response",
        "execute",
        "Execute and verify approved simulated response actions",
    ),
    "response:compensate": (
        "response",
        "compensate",
        "Authorize and execute compensating rollback for reversible responses",
    ),
    "forensics:read": (
        "forensics",
        "read",
        "Inspect forensic vault records, timelines, and custody chains",
    ),
    "forensics:collect": (
        "forensics",
        "collect",
        "Register, hash, and collect authorized forensic evidence items",
    ),
    "forensics:verify": (
        "forensics",
        "verify",
        "Execute SHA-256 evidence integrity and custody chain verification",
    ),
    "forensics:export": (
        "forensics",
        "export",
        "Create and download authorized forensic evidence export packages",
    ),
    "forensics:retention_admin": (
        "forensics",
        "retention_admin",
        "Manage evidence retention policies and legal holds",
    ),
    "report:generate": ("report", "generate", "Generate structured incident and forensic reports"),
    "report:export": ("report", "export", "Download redacted incident and executive reports"),
    "compliance:assess": (
        "compliance",
        "assess",
        "Execute compliance control assessments and automated evidence collection",
    ),
    "compliance:review": (
        "compliance",
        "review",
        "Independently review control assessments and approve compliance exceptions",
    ),
    "compliance:admin": (
        "compliance",
        "admin",
        "Manage regulatory frameworks, obligations, and compliance baselines",
    ),
    "risk:read": ("risk", "read", "View enterprise risk register, matrices, and treatment plans"),
    "risk:write": ("risk", "write", "Create and update enterprise risks and treatments"),
    "risk:accept": (
        "risk",
        "accept",
        "Independently authorize time-bounded residual risk acceptances",
    ),
    "policy:write": ("policy", "write", "Author draft laboratory information security policies"),
    "policy:review": ("policy", "review", "Peer review security policy versions"),
    "policy:activate": ("policy", "activate", "Approve and activate security policies"),
    "privacy:read": (
        "privacy",
        "read",
        "View data classifications, inventory, and privacy metrics",
    ),
    "privacy:review": ("privacy", "review", "Review DPDP privacy assessments and subject requests"),
    "retention:admin": (
        "retention",
        "admin",
        "Manage data retention policies, disposal previews, and legal holds",
    ),
    "privileged_access:request": (
        "privileged_access",
        "request",
        "Request just-in-time temporary privileged access",
    ),
    "privileged_access:approve": (
        "privileged_access",
        "approve",
        "Independently approve JIT or emergency privileged access",
    ),
    "audit:anchor": (
        "audit",
        "anchor",
        "Generate signed Merkle audit checkpoints and external anchor manifests",
    ),
    "evidence:encrypt": (
        "evidence",
        "encrypt",
        "Encrypt/decrypt AES-256-GCM vault evidence objects cleanly",
    ),
    "keys:rotate": ("keys", "rotate", "Rotate envelope encryption and checkpoint signing keys"),
    "config:review": (
        "config",
        "review",
        "Evaluate security configuration baselines and drift findings",
    ),
    "config:approve": (
        "config",
        "approve",
        "Approve baseline updates and configuration exceptions",
    ),
    "observability:read": (
        "observability",
        "read",
        "View Prometheus metrics, SLOs, operational alerts, and service health",
    ),
    "backup:create": ("backup", "create", "Create encrypted SQLite/vault backups"),
    "backup:verify": ("backup", "verify", "Verify backup integrity and decryption metadata"),
    "restore:request": ("restore", "request", "Submit isolated disaster-recovery restore requests"),
    "restore:approve": ("restore", "approve", "Independently approve recovery restore requests"),
    "restore:execute": ("restore", "execute", "Execute isolated restore and DR drill workflows"),
    "disaster_recovery:review": (
        "disaster_recovery",
        "review",
        "Review RPO/RTO drill results, BCP plans, and third-party risk",
    ),
    "governance:report": (
        "governance",
        "report",
        "View and export executive GRC, CISO overview, SBOM, and control test reports",
    ),
    "fraud:read": ("fraud", "read", "View fraud scores and XAI explanations"),
    "fraud:review": ("fraud", "review", "Approve/reject fraud reviews and submit analyst feedback"),
    "models:read": ("models", "read", "View ML models, metrics, training runs, and drift"),
    "models:train": ("models", "train", "Trigger ML model training runs and dataset generation"),
    "models:admin": ("models", "admin", "Promote/rollback models and edit risk policies"),
    "graph:read": ("graph", "read", "Inspect mule network graphs and detections"),
    "graph:write": (
        "graph",
        "write",
        "Synchronize graph projections, run analytics, and resolve entities",
    ),
    "graph:export": ("graph", "export", "Export bounded graph snapshots and reports"),
    "graph:admin": (
        "graph",
        "admin",
        "Manage graph risk policies, Neo4j config, and lab failure simulation",
    ),
    "aml:read": ("aml", "read", "View AML cases, mule investigations, and simulated SAR reports"),
    "aml:write": ("aml", "write", "Create, assign, note, and escalate AML cases"),
    "aml:review": ("aml", "review", "Approve, close, or reopen reviewed AML cases"),
    "compliance:read": ("compliance", "read", "View compliance control mappings and reports"),
    "compliance:write": ("compliance", "write", "Update compliance control statuses and evidence"),
    "ato:read": ("ato", "read", "View Account Takeover risk assessments and indicators"),
    "ato:write": ("ato", "write", "Run ATO assessments and update analyst disposition"),
    "ueba:read": ("ueba", "read", "View UEBA baselines, peer groups, and behavioural anomalies"),
    "ueba:write": ("ueba", "write", "Compute UEBA baselines, peer groups, and run comparisons"),
    "insider:read": (
        "insider",
        "read",
        "View privacy-minimized insider threat findings and restricted cases",
    ),
    "insider:write": (
        "insider",
        "write",
        "Open and update insider threat investigation notes and evidence",
    ),
    "insider:review": (
        "insider",
        "review",
        "Supervisor review and classification of insider threat investigations",
    ),
    "api_sec:read": ("api_sec", "read", "View API inventory, telemetry, and OWASP findings"),
    "network:read": (
        "network",
        "read",
        "View Suricata/Zeek flows, DNS analytics, and network findings",
    ),
    "network:ingest": ("network", "ingest", "Ingest Suricata EVE / Zeek JSON network telemetry"),
    "endpoint:read": (
        "endpoint",
        "read",
        "View endpoint inventory, findings, and CVE/KEV vulnerabilities",
    ),
    "endpoint:ingest": (
        "endpoint",
        "ingest",
        "Ingest endpoint security events and vulnerability fixtures",
    ),
    "threat_intel:write": (
        "threat_intel",
        "write",
        "Configure threat intel sources, import STIX/TI feeds, and run matching",
    ),
    "analytics:admin": (
        "analytics",
        "admin",
        "Manage entity risk policies and run Phase 6 lab analytics benchmarks",
    ),
    "correlation:read": (
        "correlation",
        "read",
        "View unified security signals, lineage, matches, and correlation health",
    ),
    "correlation:execute": (
        "correlation",
        "execute",
        "Execute cross-domain temporal correlation jobs and rule replay",
    ),
    "correlation:admin": (
        "correlation",
        "admin",
        "Author, validate, and manage correlation rules and checkpoints",
    ),
    "unified_risk:read": (
        "unified_risk",
        "read",
        "Inspect unified risk assessments, confidence breakdowns, and exposure",
    ),
    "unified_risk:policy_write": (
        "unified_risk",
        "policy_write",
        "Create draft unified risk policies and run shadow evaluations",
    ),
    "unified_risk:policy_review": (
        "unified_risk",
        "policy_review",
        "Independently approve, activate, or roll back unified risk policies",
    ),
    "investigation:read": (
        "investigation",
        "read",
        "View consolidated cyber-fraud investigations, timelines, and evidence graphs",
    ),
    "investigation:write": (
        "investigation",
        "write",
        "Create investigations, append notes/evidence, and submit analyst feedback",
    ),
    "investigation:assign": (
        "investigation",
        "assign",
        "Assign cyber-fraud investigations to SOC/Fraud analysts",
    ),
    "investigation:review": (
        "investigation",
        "review",
        "Classify, escalate, resolve, close, or reopen investigations",
    ),
    "investigation:merge": (
        "investigation",
        "merge",
        "Merge or split correlated cyber-fraud investigations",
    ),
    "investigation:export": (
        "investigation",
        "export",
        "Export bounded investigation graphs and threat-hunting results",
    ),
    "threat_hunting:read": (
        "threat_hunting",
        "read",
        "Execute bounded cross-domain threat hunting searches",
    ),
}

# 12 required roles enforcing separation of duties (e.g., Maker != Checker, Auditor read-only)
ROLE_DEFINITIONS: dict[str, tuple[str, str, list[str]]] = {
    "super_admin": (
        "Super Administrator",
        "Platform administration and IAM governance (cannot self-approve banking transactions).",
        [
            "users:read",
            "users:write",
            "roles:read",
            "roles:assign",
            "audit:read",
            "audit:verify",
            "system:read",
            "system:admin",
            "siem:read",
            "siem:write",
            "siem:ingest",
            "siem:suppress",
            "integrations:read",
            "integrations:write",
            "alerts:read",
            "incidents:read",
            "soar:read",
            "compliance:read",
            "customers:read",
            "customers:write",
            "accounts:read",
            "accounts:write",
            "beneficiaries:read",
            "ledger:read",
            "ledger:reconcile",
            "simulation:run",
            "transactions:read",
            "fraud:read",
            "models:read",
            "models:train",
            "models:admin",
            "graph:read",
            "graph:write",
            "graph:export",
            "graph:admin",
            "aml:read",
            "ato:read",
            "ueba:read",
            "insider:read",
            "api_sec:read",
            "network:read",
            "network:ingest",
            "endpoint:read",
            "endpoint:ingest",
            "threat_intel:write",
            "analytics:admin",
            "correlation:read",
            "correlation:execute",
            "correlation:admin",
            "unified_risk:read",
            "unified_risk:policy_write",
            "investigation:read",
            "investigation:export",
            "threat_hunting:read",
            "soar:playbook_write",
            "forensics:read",
            "forensics:verify",
            "forensics:retention_admin",
            "report:generate",
            "compliance:admin",
            "compliance:assess",
            "risk:read",
            "risk:write",
            "policy:write",
            "privacy:read",
            "privacy:review",
            "evidence:encrypt",
            "config:review",
            "observability:read",
            "backup:create",
            "backup:verify",
            "restore:request",
            "disaster_recovery:review",
            "privileged_access:request",
            "audit:anchor",
            "keys:rotate",
            "governance:report",
        ],
    ),
    "soc_manager": (
        "SOC Manager",
        "Oversees SOC operations, escalations, and sensitive SOAR approvals.",
        [
            "users:read",
            "roles:read",
            "audit:read",
            "audit:verify",
            "system:read",
            "siem:read",
            "siem:write",
            "siem:ingest",
            "siem:suppress",
            "integrations:read",
            "integrations:write",
            "alerts:read",
            "alerts:triage",
            "incidents:read",
            "incidents:write",
            "incidents:assign",
            "incidents:declare",
            "incidents:review",
            "incidents:close",
            "soar:read",
            "soar:approve",
            "soar:execute",
            "soar:cancel",
            "soar:playbook_review",
            "soar:playbook_activate",
            "response:approve",
            "response:execute",
            "response:compensate",
            "forensics:read",
            "forensics:verify",
            "forensics:export",
            "forensics:retention_admin",
            "report:generate",
            "report:export",
            "compliance:admin",
            "compliance:review",
            "risk:read",
            "risk:write",
            "risk:accept",
            "policy:review",
            "policy:activate",
            "privacy:read",
            "retention:admin",
            "privileged_access:approve",
            "audit:anchor",
            "evidence:encrypt",
            "keys:rotate",
            "config:approve",
            "observability:read",
            "backup:create",
            "backup:verify",
            "restore:approve",
            "restore:execute",
            "disaster_recovery:review",
            "governance:report",
            "fraud:read",
            "fraud:review",
            "models:read",
            "models:train",
            "models:admin",
            "graph:read",
            "graph:write",
            "graph:export",
            "graph:admin",
            "aml:read",
            "aml:write",
            "aml:review",
            "transactions:read",
            "transactions:risk_review",
            "transactions:reverse",
            "customers:read",
            "accounts:read",
            "accounts:write",
            "beneficiaries:read",
            "beneficiaries:approve",
            "ledger:read",
            "ledger:reconcile",
            "simulation:run",
            "compliance:read",
            "ato:read",
            "ato:write",
            "ueba:read",
            "ueba:write",
            "insider:read",
            "insider:write",
            "insider:review",
            "api_sec:read",
            "network:read",
            "network:ingest",
            "endpoint:read",
            "endpoint:ingest",
            "threat_intel:write",
            "analytics:admin",
            "correlation:read",
            "correlation:execute",
            "correlation:admin",
            "unified_risk:read",
            "unified_risk:policy_write",
            "unified_risk:policy_review",
            "investigation:read",
            "investigation:write",
            "investigation:assign",
            "investigation:review",
            "investigation:merge",
            "investigation:export",
            "threat_hunting:read",
        ],
    ),
    "soc_analyst_l1": (
        "SOC Analyst L1",
        "First-line alert triage and SIEM event inspection.",
        [
            "system:read",
            "siem:read",
            "integrations:read",
            "alerts:read",
            "alerts:triage",
            "incidents:read",
            "soar:read",
            "forensics:read",
            "compliance:read",
            "observability:read",
            "ato:read",
            "api_sec:read",
            "network:read",
            "endpoint:read",
            "correlation:read",
            "unified_risk:read",
            "investigation:read",
        ],
    ),
    "soc_analyst_l2": (
        "SOC Analyst L2",
        "Incident investigation, alert correlation, and graph triage.",
        [
            "system:read",
            "siem:read",
            "integrations:read",
            "alerts:read",
            "alerts:triage",
            "incidents:read",
            "incidents:write",
            "incidents:assign",
            "soar:read",
            "soar:execute",
            "response:request",
            "forensics:read",
            "forensics:collect",
            "forensics:verify",
            "report:generate",
            "compliance:read",
            "risk:read",
            "privacy:read",
            "observability:read",
            "privileged_access:request",
            "fraud:read",
            "models:read",
            "graph:read",
            "aml:read",
            "transactions:read",
            "ato:read",
            "ato:write",
            "ueba:read",
            "api_sec:read",
            "network:read",
            "endpoint:read",
        ],
    ),
    "soc_analyst_l3": (
        "SOC Analyst L3",
        "Senior threat hunting, rule authoring, forensics, and deep investigations.",
        [
            "system:read",
            "audit:read",
            "audit:verify",
            "siem:read",
            "siem:write",
            "siem:ingest",
            "siem:suppress",
            "integrations:read",
            "alerts:read",
            "alerts:triage",
            "incidents:read",
            "incidents:write",
            "incidents:assign",
            "incidents:declare",
            "soar:read",
            "soar:execute",
            "soar:cancel",
            "soar:playbook_write",
            "response:request",
            "response:execute",
            "forensics:read",
            "forensics:collect",
            "forensics:verify",
            "forensics:export",
            "report:generate",
            "report:export",
            "compliance:read",
            "compliance:assess",
            "risk:read",
            "risk:write",
            "policy:write",
            "privacy:read",
            "privileged_access:request",
            "evidence:encrypt",
            "config:review",
            "observability:read",
            "backup:create",
            "backup:verify",
            "restore:request",
            "governance:report",
            "fraud:read",
            "models:read",
            "graph:read",
            "graph:write",
            "graph:export",
            "aml:read",
            "aml:write",
            "transactions:read",
            "customers:read",
            "accounts:read",
            "ledger:read",
            "ato:read",
            "ato:write",
            "ueba:read",
            "ueba:write",
            "insider:read",
            "insider:write",
            "api_sec:read",
            "network:read",
            "network:ingest",
            "endpoint:read",
            "endpoint:ingest",
            "threat_intel:write",
            "correlation:read",
            "correlation:execute",
            "correlation:admin",
            "unified_risk:read",
            "unified_risk:policy_write",
            "investigation:read",
            "investigation:write",
            "investigation:assign",
            "investigation:merge",
            "investigation:export",
            "threat_hunting:read",
        ],
    ),
    "fraud_analyst": (
        "Fraud Analyst",
        "Financial fraud investigation, XAI review, and mule network analysis.",
        [
            "system:read",
            "transactions:read",
            "transactions:risk_review",
            "customers:read",
            "accounts:read",
            "beneficiaries:read",
            "ledger:read",
            "siem:read",
            "fraud:read",
            "fraud:review",
            "models:read",
            "models:train",
            "graph:read",
            "graph:write",
            "graph:export",
            "aml:read",
            "aml:write",
            "alerts:read",
            "alerts:triage",
            "incidents:read",
            "incidents:write",
            "soar:read",
            "soar:execute",
            "response:request",
            "forensics:read",
            "forensics:collect",
            "report:generate",
            "compliance:read",
            "risk:read",
            "privacy:read",
            "observability:read",
            "ato:read",
            "ato:write",
            "ueba:read",
            "api_sec:read",
            "correlation:read",
            "unified_risk:read",
            "investigation:read",
            "investigation:write",
            "investigation:export",
            "threat_hunting:read",
        ],
    ),
    "banking_maker": (
        "Banking Maker",
        "Creates and submits simulated banking transactions (strictly barred from approving).",
        [
            "system:read",
            "customers:read",
            "customers:write",
            "accounts:read",
            "accounts:write",
            "beneficiaries:read",
            "beneficiaries:write",
            "transactions:create",
            "transactions:submit",
            "transactions:read",
            "ledger:read",
        ],
    ),
    "banking_checker": (
        "Banking Checker",
        "Reviews and approves/rejects pending transactions (strictly barred from creating).",
        [
            "system:read",
            "customers:read",
            "accounts:read",
            "beneficiaries:read",
            "beneficiaries:approve",
            "transactions:approve",
            "transactions:reject",
            "transactions:reverse",
            "transactions:read",
            "ledger:read",
            "ledger:reconcile",
        ],
    ),
    "compliance_officer": (
        "Compliance Officer",
        "Manages regulatory control mappings, gap analysis, and audit exports.",
        [
            "system:read",
            "audit:read",
            "audit:verify",
            "compliance:read",
            "compliance:write",
            "compliance:assess",
            "compliance:review",
            "risk:read",
            "risk:accept",
            "policy:review",
            "privacy:read",
            "privacy:review",
            "disaster_recovery:review",
            "governance:report",
            "graph:read",
            "aml:read",
            "aml:review",
            "incidents:read",
            "incidents:review",
            "soar:read",
            "soar:playbook_review",
            "forensics:read",
            "forensics:verify",
            "report:generate",
            "report:export",
            "insider:read",
            "insider:review",
            "api_sec:read",
            "correlation:read",
            "unified_risk:read",
            "unified_risk:policy_review",
            "investigation:read",
            "investigation:review",
        ],
    ),
    "auditor": (
        "Auditor",
        "Independent read-only audit & chain verification (zero mutating privileges).",
        [
            "system:read",
            "users:read",
            "roles:read",
            "audit:read",
            "audit:verify",
            "compliance:read",
            "transactions:read",
            "customers:read",
            "accounts:read",
            "ledger:read",
            "ledger:reconcile",
            "siem:read",
            "incidents:read",
            "soar:read",
            "forensics:read",
            "risk:read",
            "privacy:read",
            "observability:read",
            "governance:report",
            "fraud:read",
            "models:read",
            "graph:read",
            "aml:read",
            "ato:read",
            "ueba:read",
            "insider:read",
            "api_sec:read",
            "network:read",
            "endpoint:read",
            "correlation:read",
            "unified_risk:read",
            "investigation:read",
        ],
    ),
    "read_only_observer": (
        "Read-only Observer",
        "Read-only visibility into SOC health and summarized metrics.",
        ["system:read", "alerts:read", "incidents:read"],
    ),
    "simulated_customer": (
        "Simulated Customer",
        "End-user portal role for synthetic banking simulation only.",
        [
            "customers:read",
            "accounts:read",
            "beneficiaries:read",
            "beneficiaries:write",
            "transactions:create",
            "transactions:submit",
            "transactions:read",
        ],
    ),
}


@dataclass(slots=True)
class AuthenticatedPrincipal:
    user: User
    session_id: str
    roles: list[str]
    permissions: set[str]
    mfa_verified: bool
    org_id: str = "default-org"


def get_user_roles_and_permissions(db: Session, user_id: str) -> tuple[list[str], set[str]]:
    from app.core.cache import rbac_cache

    cached = rbac_cache.get(f"user:{user_id}")
    if cached is not None:
        return list(cached[0]), set(cached[1])

    role_rows = db.execute(
        select(Role.name, Permission.code)
        .select_from(UserRole)
        .join(Role, UserRole.role_id == Role.id)
        .outerjoin(RolePermission, RolePermission.role_id == Role.id)
        .outerjoin(Permission, Permission.id == RolePermission.permission_id)
        .where(UserRole.user_id == user_id)
    ).all()

    roles_set: set[str] = set()
    perms: set[str] = set()
    for role_name, perm_code in role_rows:
        roles_set.add(role_name)
        if perm_code:
            perms.add(perm_code)
    sorted_roles = sorted(roles_set)
    rbac_cache.set(f"user:{user_id}", (tuple(sorted_roles), frozenset(perms)))
    return sorted_roles, perms


def invalidate_rbac_cache(user_id: str | None = None) -> None:
    from app.core.cache import rbac_cache

    if user_id:
        rbac_cache.invalidate(f"user:{user_id}")
    else:
        rbac_cache.invalidate()


def get_current_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> AuthenticatedPrincipal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer authentication token.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid access token.",
        ) from exc

    user_id = payload.get("sub")
    session_id = payload.get("sid")

    session_row = db.get(UserSession, session_id)
    now = utc_now()
    if session_row is None or session_row.is_revoked or session_row.user_id != user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is revoked or invalid.",
        )

    exp_utc = (
        session_row.expires_at
        if session_row.expires_at.tzinfo is not None
        else session_row.expires_at.replace(tzinfo=now.tzinfo)
    )
    created_utc = (
        session_row.created_at
        if session_row.created_at.tzinfo is not None
        else session_row.created_at.replace(tzinfo=now.tzinfo)
    )
    # Zero Trust maximum 8-hour session lifetime check
    if exp_utc <= now or (now - created_utc).total_seconds() > 28800:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session lifetime exceeded 8-hour Zero Trust window or expired.",
        )

    user = db.get(User, user_id)
    if user is None or not user.is_active or user.is_locked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive or locked.",
        )

    roles, perms = get_user_roles_and_permissions(db, user.id)
    last_seen = session_row.last_seen_at
    if last_seen is not None and last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=now.tzinfo)
    # Debounce last_seen_at writes to once per 60s so HTTP GETs do not acquire SQLite write locks
    if last_seen is None or (now - last_seen).total_seconds() >= 60.0:
        session_row.last_seen_at = now
        db.commit()

    from app.core.tenant import apply_pg_tenant_rls_context

    effective_org = getattr(user, "org_id", None) or "default-org"
    apply_pg_tenant_rls_context(db, effective_org)

    principal = AuthenticatedPrincipal(
        user=user,
        session_id=session_row.id,
        roles=roles,
        permissions=perms,
        mfa_verified=bool(payload.get("mfa_verified", False)),
        org_id=effective_org,
    )
    request.state.actor_email = user.email
    request.state.actor_user_id = user.id
    return principal


def require_permissions(*required: str):
    """Dependency enforcing RBAC permissions plus runtime Zero Trust policy checks."""

    def _checker(
        request: Request,
        principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
        db: Annotated[Session, Depends(get_db)],
    ) -> AuthenticatedPrincipal:
        # 1. Defense-in-depth Zero Trust check: read-only auditor role cannot mutate via HTTP
        if (
            "auditor" in principal.roles
            and request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
            and not request.url.path.endswith(("/verify", "/auth/logout", "/auth/refresh"))
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Zero Trust policy: auditor role is strictly read-only.",
            )

        # 2. Contextual Zero Trust risk gate: critical entity risk blocks unverified mutations
        if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            from app.models.security_analytics import SecurityEntityProfile

            profile = db.execute(
                select(SecurityEntityProfile).where(
                    SecurityEntityProfile.external_id.in_(
                        [principal.user.id, principal.user.email]
                    ),
                    SecurityEntityProfile.latest_risk_score >= 85.0,
                )
            ).scalar_one_or_none()
            if profile is not None and not principal.mfa_verified:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Zero Trust risk gate: high entity risk requires verified MFA session.",
                )

        # 2b. Mandatory password rotation enforcement
        if principal.user.must_rotate_password and not request.url.path.endswith(
            ("/auth/change-password", "/auth/me", "/auth/logout", "/auth/refresh")
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "PASSWORD_ROTATION_REQUIRED: "
                    "change your password before accessing resources."
                ),
            )

        # 2c. Mandatory MFA enforcement for privileged roles in LIVE deployments
        from app.core.config import get_settings

        settings = get_settings()
        privileged_roles = {
            "super_admin",
            "soc_manager",
            "soc_analyst_l3",
            "soc_analyst_l2",
            "fraud_analyst",
            "banking_checker",
            "compliance_officer",
        }
        if (
            settings.operating_mode.upper() == "LIVE"
            and settings.enforce_privileged_mfa_in_live
            and settings.app_env.lower() != "testing"
            and any(r in privileged_roles for r in principal.roles)
            and not principal.mfa_verified
            and not request.url.path.endswith(
                ("/auth/mfa/setup", "/auth/mfa/verify", "/auth/me", "/auth/logout", "/auth/refresh")
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "MFA_ENROLLMENT_REQUIRED: "
                    "privileged LIVE accounts must enroll and verify MFA."
                ),
            )

        # 3. Deterministic permission check
        missing = [perm for perm in required if perm not in principal.permissions]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permissions: {', '.join(missing)}",
            )
        return principal

    return _checker
