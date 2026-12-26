"""Local MITRE ATT&CK v16.1 tactics and techniques catalog for BANK-SHIELD XDR."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.siem import MitreTactic, MitreTechnique

ATTACK_VERSION = "16.1"

TACTICS: list[tuple[str, str, str, str]] = [
    ("TA0001", "Initial Access", "initial-access", "Adversary entry vectors into systems."),
    (
        "TA0003",
        "Persistence",
        "persistence",
        "Maintaining foothold across restarts or credential changes.",
    ),
    ("TA0004", "Privilege Escalation", "privilege-escalation", "Gaining higher-level permissions."),
    ("TA0005", "Defense Evasion", "defense-evasion", "Avoiding detection or impairing controls."),
    (
        "TA0006",
        "Credential Access",
        "credential-access",
        "Stealing or guessing account credentials.",
    ),
    ("TA0007", "Discovery", "discovery", "Enumerating accounts, services, and network topology."),
    (
        "TA0010",
        "Exfiltration",
        "exfiltration",
        "Moving sensitive data outside authorized boundaries.",
    ),
    (
        "TA0011",
        "Command and Control",
        "command-and-control",
        "Communicating with adversary infrastructure.",
    ),
]

TECHNIQUES: list[tuple[str, str | None, str, str, str]] = [
    ("T1110", None, "TA0006", "Brute Force", "Repeatedly guessing credentials or MFA codes."),
    (
        "T1110.001",
        "T1110",
        "TA0006",
        "Password Guessing",
        "Repeated login attempts against single accounts.",
    ),
    (
        "T1110.003",
        "T1110",
        "TA0006",
        "Password Spraying",
        "Testing a single password across many accounts.",
    ),
    ("T1110.004", "T1110", "TA0006", "Credential Stuffing", "Replaying breached credential pairs."),
    (
        "T1078",
        None,
        "TA0001",
        "Valid Accounts",
        "Abuse of legitimate credentials to gain unauthorized access.",
    ),
    (
        "T1078.003",
        "T1078",
        "TA0004",
        "Local Accounts",
        "Abuse of privileged or local operator accounts.",
    ),
    (
        "T1098",
        None,
        "TA0003",
        "Account Manipulation",
        "Unauthorized role, credential, or MFA changes.",
    ),
    ("T1087", None, "TA0007", "Account Discovery", "Enumerating customer, bank, or user accounts."),
    (
        "T1046",
        None,
        "TA0007",
        "Network Service Discovery",
        "Scanning hosts and ports for exposed services.",
    ),
    (
        "T1562",
        None,
        "TA0005",
        "Impair Defenses",
        "Disabling detection rules, logging, or security controls.",
    ),
    (
        "T1070",
        None,
        "TA0005",
        "Indicator Removal",
        "Modifying or deleting audit logs and forensic traces.",
    ),
    (
        "T1567",
        None,
        "TA0010",
        "Exfiltration Over Web Service",
        "Bulk extraction of records via web/API channels.",
    ),
    (
        "T1190",
        None,
        "TA0001",
        "Exploit Public-Facing Application",
        "Abusing exposed APIs or web endpoints.",
    ),
    ("T1071", None, "TA0011", "Application Layer Protocol", "Malicious C2 or DNS communication."),
]


def ensure_mitre_catalog(db: Session) -> dict[str, MitreTechnique]:
    tactic_map: dict[str, MitreTactic] = {}
    for tac_id, name, short_name, desc in TACTICS:
        row = db.execute(
            select(MitreTactic).where(MitreTactic.tactic_id == tac_id)
        ).scalar_one_or_none()
        if row is None:
            row = MitreTactic(
                tactic_id=tac_id,
                name=name,
                short_name=short_name,
                description=desc,
                attack_version=ATTACK_VERSION,
            )
            db.add(row)
            db.flush()
        tactic_map[tac_id] = row

    tech_map: dict[str, MitreTechnique] = {}
    for tech_id, parent_id, tac_id, name, desc in TECHNIQUES:
        row = db.execute(
            select(MitreTechnique).where(MitreTechnique.technique_id == tech_id)
        ).scalar_one_or_none()
        if row is None:
            url_id = tech_id.replace(".", "/")
            row = MitreTechnique(
                technique_id=tech_id,
                parent_technique_id=parent_id,
                tactic_id=tactic_map[tac_id].id,
                name=name,
                description=desc,
                url=f"https://attack.mitre.org/techniques/{url_id}/",
                attack_version=ATTACK_VERSION,
            )
            db.add(row)
            db.flush()
        tech_map[tech_id] = row
    return tech_map
