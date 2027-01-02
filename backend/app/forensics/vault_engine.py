"""Phase 8 Digital Forensics Vault, Chain-of-Custody, Static Analysis & Timeline Reconstruction."""

import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.security import canonical_sha256, utc_now
from app.models.correlation import InvestigationTimeline
from app.models.soar_forensics import (
    EvidenceAccessLog,
    EvidenceCustodyRecord,
    EvidenceIntegrityCheck,
    EvidenceLegalHold,
    EvidenceRetentionPolicy,
    ForensicEvidence,
    ForensicEvidenceDerivative,
    Incident,
    ResponseActionRequest,
    SoarExecution,
)
from app.soar.incidents_engine import emit_notification

_DEFAULT_VAULT_ROOT = (Path(__file__).resolve().parents[2] / "data" / "forensic_vault").resolve()
VAULT_ROOT = _DEFAULT_VAULT_ROOT
MAX_EVIDENCE_BYTES = 5 * 1024 * 1024  # 5 MiB size limit per evidence object
GENESIS_HASH = "0" * 64

SAFE_PATTERN_RULES: list[tuple[str, str, bytes]] = [
    ("BENIGN_EICAR_TEST_MARKER", "LOW", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"),
    ("SUSPICIOUS_POWERSHELL_ENCODED_SYNTH", "MEDIUM", b"-EncodedCommand"),
    ("POTENTIAL_CREDENTIAL_DUMP_REF_SYNTH", "HIGH", b"lsass_sim_dump"),
    ("SYNTHETIC_RANSOM_NOTE_MARKER", "CRITICAL", b"BANKSHIELD_SIM_RANSOM_TEST"),
]


def _resolved_vault_root() -> Path:
    if VAULT_ROOT != _DEFAULT_VAULT_ROOT:
        return VAULT_ROOT.resolve()
    return get_settings().mode_data_dir("forensic_vault").resolve()


def _ensure_vault_dir() -> Path:
    root = _resolved_vault_root()
    root.mkdir(parents=True, exist_ok=True)
    return root


def atomic_write_restricted(dest: Path, data: bytes) -> None:
    """Atomically write bytes via sibling temp file + os.replace with 0o600 permissions."""
    tmp = dest.with_suffix(f".{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_bytes(data)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, dest)


def resolve_safe_vault_path(storage_key: str) -> Path:
    """Prevent path traversal outside VAULT_ROOT."""
    if not storage_key or "/" in storage_key or "\\" in storage_key or ".." in storage_key:
        raise ValueError("Invalid evidence storage key (path traversal blocked).")
    root = _ensure_vault_dir()
    candidate = (root / storage_key).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("Resolved evidence path escapes restricted vault directory.")
    return candidate


def run_safe_static_analysis(raw_bytes: bytes, *, filename: str) -> dict[str, Any]:
    """Static metadata + local safe signature inspection (never executes untrusted files)."""
    from app.siem.rust_bridge import analyze_forensic_bytes_rust

    # Non-cryptographic legacy malware-hash IOC lookups only; SHA-256 + Ed25519 govern integrity
    sha1_val = hashlib.sha1(raw_bytes, usedforsecurity=False).hexdigest()  # nosec B324  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    md5_val = hashlib.md5(raw_bytes, usedforsecurity=False).hexdigest()  # nosec B324

    rust_rep = analyze_forensic_bytes_rust(raw_bytes, filename)
    if rust_rep is not None:
        rust_rep["sha1_legacy_indicator"] = sha1_val
        rust_rep["md5_legacy_indicator"] = md5_val
        rust_rep["clamav_adapter_status"] = "LOCAL_PATTERN_ONLY_FIXTURE"
        return rust_rep

    sha256_val = hashlib.sha256(raw_bytes).hexdigest()
    matched_rules = [
        {"rule": rname, "severity": rsev}
        for rname, rsev, pat in SAFE_PATTERN_RULES
        if pat in raw_bytes
    ]
    return {
        "sha256": sha256_val,
        "sha1_legacy_indicator": sha1_val,
        "md5_legacy_indicator": md5_val,
        "integrity_algorithm": "SHA-256 (MD5/SHA-1 recorded strictly for legacy IOC matching)",
        "size_bytes": len(raw_bytes),
        "safe_filename": Path(filename).name[:120],
        "yara_style_matches": matched_rules,
        "executed": False,
        "clamav_adapter_status": "LOCAL_PATTERN_ONLY_FIXTURE",
    }


def _append_custody(
    db: Session,
    *,
    evidence: ForensicEvidence,
    action: str,
    actor_user_id: str | None,
    actor_identity: str,
    reason: str,
) -> EvidenceCustodyRecord:
    last_rec = db.execute(
        select(EvidenceCustodyRecord)
        .where(EvidenceCustodyRecord.evidence_id == evidence.id)
        .order_by(EvidenceCustodyRecord.sequence_no.desc())
        .limit(1)
    ).scalar_one_or_none()
    seq = (last_rec.sequence_no + 1) if last_rec else 1
    prev_id = last_rec.id if last_rec else None
    prev_hash = last_rec.current_record_hash if last_rec else GENESIS_HASH
    ts = utc_now()
    curr_hash = canonical_sha256(
        {
            "evidence_id": evidence.id,
            "evidence_sha256": evidence.sha256_hash,
            "seq": seq,
            "action": action,
            "actor": actor_identity,
            "reason": reason,
            "prev_hash": prev_hash,
            "ts": ts.isoformat(),
        }
    )
    rec = EvidenceCustodyRecord(
        evidence_id=evidence.id,
        sequence_no=seq,
        actor_user_id=actor_user_id,
        actor_identity=actor_identity[:128],
        action=action[:48],
        reason=reason[:255],
        prev_custody_id=prev_id,
        prev_record_hash=prev_hash,
        current_record_hash=curr_hash,
        verification_result="VALID",
        created_at=ts,
    )
    db.add(rec)
    db.flush()
    return rec


def ensure_default_retention_policies(db: Session) -> int:
    created = 0
    for code, cls, days in (
        ("RET_BANKING_FRAUD_7Y", "FINANCIAL_FORENSICS", 2555),
        ("RET_SOC_STANDARD_1Y", "RESTRICTED_SOC", 365),
    ):
        existing = db.execute(
            select(EvidenceRetentionPolicy).where(EvidenceRetentionPolicy.policy_code == code)
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                EvidenceRetentionPolicy(
                    policy_code=code,
                    classification=cls,
                    retention_days=days,
                    auto_dispose_allowed=False,
                )
            )
            created += 1
    db.flush()
    return created


def register_forensic_evidence(
    db: Session,
    *,
    raw_bytes: bytes,
    file_name: str,
    evidence_type: str,
    original_source: str,
    collection_method: str,
    collector_user_id: str,
    collector_identity: str,
    incident_id: str | None = None,
    media_type: str = "application/json",
    classification: str = "RESTRICTED_SOC",
) -> ForensicEvidence:
    if len(raw_bytes) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"Evidence payload exceeds max limit ({MAX_EVIDENCE_BYTES} bytes).")
    if ".." in file_name or "/" in file_name or "\\" in file_name:
        raise ValueError("Unsafe path characters rejected in evidence filename.")
    if incident_id and db.get(Incident, incident_id) is None:
        raise ValueError("Referenced incident not found.")

    ensure_default_retention_policies(db)
    analysis = run_safe_static_analysis(raw_bytes, filename=file_name)
    storage_key = f"ev-{uuid.uuid4().hex}.bin"
    dest = resolve_safe_vault_path(storage_key)
    atomic_write_restricted(dest, raw_bytes)

    ev = ForensicEvidence(
        evidence_code=f"EVD-{uuid.uuid4().hex[:8].upper()}",
        incident_id=incident_id,
        evidence_type=evidence_type[:48],
        original_source=original_source[:120],
        collection_method=collection_method[:48],
        collector_identity=collector_identity[:128],
        file_name=Path(file_name).name[:180],
        media_type=media_type[:80],
        file_size_bytes=len(raw_bytes),
        sha256_hash=analysis["sha256"],
        sha1_legacy=analysis["sha1_legacy_indicator"],
        md5_legacy=analysis["md5_legacy_indicator"],
        storage_key=storage_key,
        classification=classification[:32],
        static_analysis_json=json.dumps(analysis),
    )
    db.add(ev)
    db.flush()

    _append_custody(
        db,
        evidence=ev,
        action="ACQUIRED_AND_HASHED",
        actor_user_id=collector_user_id,
        actor_identity=collector_identity,
        reason=f"Registered from {original_source} via {collection_method}.",
    )
    db.add(
        EvidenceAccessLog(
            evidence_id=ev.id,
            actor_user_id=collector_user_id,
            access_type="REGISTER",
            outcome="SUCCESS",
        )
    )
    record_audit_log(
        db,
        action="FORENSIC_EVIDENCE_REGISTERED",
        resource_type="forensic_evidence",
        resource_id=ev.id,
        outcome="SUCCESS",
        actor_user_id=collector_user_id,
        actor_email=collector_identity,
        details={"evidence_code": ev.evidence_code, "sha256": ev.sha256_hash},
    )
    db.flush()
    return ev


def read_evidence_plaintext_bytes(db: Session, ev: ForensicEvidence) -> bytes | None:
    """Read forensic evidence plaintext from disk or transparent AES-256-GCM decryption."""
    path = resolve_safe_vault_path(ev.storage_key)
    if path.exists():
        return path.read_bytes()
    from app.models.enterprise_grc import EvidenceEncryptionMetadata

    meta = db.execute(
        select(EvidenceEncryptionMetadata).where(
            EvidenceEncryptionMetadata.evidence_id == ev.id
        )
    ).scalar_one_or_none()
    if meta is not None:
        from app.enterprise.zero_trust_crypto_privacy import decrypt_vault_evidence

        return decrypt_vault_evidence(db, evidence_id=ev.id)
    return None


def verify_evidence_integrity(
    db: Session,
    *,
    evidence_id: str,
    actor_user_id: str | None = None,
    actor_identity: str = "system",
) -> dict[str, Any]:
    """Recompute SHA-256 against vault storage & verify canonical chain-of-custody hashes."""
    ev = db.get(ForensicEvidence, evidence_id)
    if ev is None:
        raise ValueError("Forensic evidence item not found.")

    raw_pt = read_evidence_plaintext_bytes(db, ev)
    if raw_pt is None:
        observed_sha = "MISSING_FILE"
        file_ok = False
    else:
        observed_sha = hashlib.sha256(raw_pt).hexdigest()
        file_ok = observed_sha == ev.sha256_hash

    custody_rows = (
        db.execute(
            select(EvidenceCustodyRecord)
            .where(EvidenceCustodyRecord.evidence_id == ev.id)
            .order_by(EvidenceCustodyRecord.sequence_no.asc())
        )
        .scalars()
        .all()
    )
    chain_ok = len(custody_rows) >= 1
    expected_prev = GENESIS_HASH
    for row in custody_rows:
        if row.prev_record_hash != expected_prev:
            chain_ok = False
            break
        expected_prev = row.current_record_hash

    status = (
        "VERIFIED" if (file_ok and chain_ok) else ("MISSING" if raw_pt is None else "TAMPERED")
    )
    ev.integrity_status = status

    db.add(
        EvidenceIntegrityCheck(
            evidence_id=ev.id,
            checked_by_user_id=actor_user_id,
            expected_sha256=ev.sha256_hash,
            observed_sha256=observed_sha,
            custody_chain_valid=chain_ok,
            status=status,
        )
    )
    if status != "VERIFIED":
        emit_notification(
            db,
            incident_id=ev.incident_id,
            event_type="EVIDENCE_INTEGRITY_FAILURE",
            recipient_role="soc_manager",
            title=f"Evidence Integrity Alert: {ev.evidence_code}",
            message_redacted=f"Evidence {ev.evidence_code} integrity check status={status}.",
            dedup_scope=f"{ev.evidence_code}-{status}",
        )
        record_audit_log(
            db,
            action="EVIDENCE_INTEGRITY_FAILURE",
            resource_type="forensic_evidence",
            resource_id=ev.id,
            outcome="FAILURE",
            actor_user_id=actor_user_id,
            actor_email=actor_identity,
            details={"expected": ev.sha256_hash, "observed": observed_sha, "chain_ok": chain_ok},
        )
    else:
        _append_custody(
            db,
            evidence=ev,
            action="INTEGRITY_VERIFIED",
            actor_user_id=actor_user_id,
            actor_identity=actor_identity,
            reason="SHA-256 and custody hash chain verified.",
        )

    db.flush()
    return {
        "evidence_id": ev.id,
        "evidence_code": ev.evidence_code,
        "status": status,
        "file_sha256_match": file_ok,
        "custody_chain_valid": chain_ok,
        "expected_sha256": ev.sha256_hash,
        "observed_sha256": observed_sha,
        "custody_note": (
            "Local SHA-256 hash chains provide tamper-evidence only and are not WORM-immutable "
            "against privileged host/DB compromise; Phase 9 adds external anchoring."
        ),
    }


def create_evidence_derivative(
    db: Session,
    *,
    parent_evidence_id: str,
    derivative_type: str,
    summary: str,
    transformed_bytes: bytes,
    actor_user_id: str,
    actor_identity: str,
) -> ForensicEvidenceDerivative:
    """Store transformed analysis separately without altering the original evidence."""
    ev = db.get(ForensicEvidence, parent_evidence_id)
    if ev is None:
        raise ValueError("Parent evidence item not found.")
    deriv = ForensicEvidenceDerivative(
        parent_evidence_id=ev.id,
        derivative_type=derivative_type[:48],
        sha256_hash=hashlib.sha256(transformed_bytes).hexdigest(),
        summary=summary[:255],
        created_by_user_id=actor_user_id,
    )
    db.add(deriv)
    _append_custody(
        db,
        evidence=ev,
        action="DERIVATIVE_ANALYSIS_CREATED",
        actor_user_id=actor_user_id,
        actor_identity=actor_identity,
        reason=f"Derived {derivative_type}: {summary[:120]}",
    )
    db.flush()
    return deriv


def place_legal_hold(
    db: Session,
    *,
    evidence_id: str,
    hold_reason: str,
    actor_user_id: str,
    actor_identity: str,
) -> EvidenceLegalHold:
    ev = db.get(ForensicEvidence, evidence_id)
    if ev is None:
        raise ValueError("Forensic evidence item not found.")
    ev.legal_hold = True
    hold = EvidenceLegalHold(
        evidence_id=ev.id,
        hold_reason=hold_reason[:255],
        placed_by_user_id=actor_user_id,
        is_active=True,
    )
    db.add(hold)
    _append_custody(
        db,
        evidence=ev,
        action="LEGAL_HOLD_PLACED",
        actor_user_id=actor_user_id,
        actor_identity=actor_identity,
        reason=hold_reason[:255],
    )
    db.flush()
    return hold


def dispose_evidence_checked(db: Session, *, evidence_id: str, actor_user_id: str) -> None:
    """Enforce retention and legal-hold barriers before allowing evidence disposal."""
    ev = db.get(ForensicEvidence, evidence_id)
    if ev is None:
        raise ValueError("Forensic evidence item not found.")
    if ev.legal_hold:
        raise PermissionError("Cannot dispose evidence under active Legal Hold.")
    active_hold = db.execute(
        select(EvidenceLegalHold).where(
            EvidenceLegalHold.evidence_id == ev.id, EvidenceLegalHold.is_active.is_(True)
        )
    ).scalar_one_or_none()
    if active_hold is not None:
        raise PermissionError("Cannot dispose evidence under active Legal Hold.")
    acq = (
        ev.acquired_at if ev.acquired_at.tzinfo is not None else ev.acquired_at.replace(tzinfo=UTC)
    )
    if (utc_now() - acq).days < ev.retention_days:
        raise PermissionError(
            f"Retention period ({ev.retention_days} days) has not elapsed; disposal blocked."
        )


def collect_fixture_adapter_evidence(
    db: Session,
    *,
    adapter_name: str,
    incident_id: str,
    actor_user_id: str,
    actor_identity: str,
) -> ForensicEvidence:
    """Collect harmless synthetic forensic fixture telemetry for supported adapters."""
    adp = adapter_name.upper().strip()
    if adp not in {
        "WAZUH_METADATA",
        "WINDOWS_SECURITY",
        "SYSMON",
        "LINUX_AUDITD",
        "ZEEK",
        "SURICATA_EVE",
        "OSQUERY",
        "VELOCIRAPTOR",
    }:
        raise ValueError(f"Unsupported acquisition adapter '{adapter_name}'.")
    fixture_payload = {
        "adapter": adp,
        "mode": "FIXTURE_SYNTHETIC_ONLY",
        "collected_at": utc_now().isoformat(),
        "incident_id": incident_id,
        "note": (
            f"Synthetic {adp} telemetry fixture; remote disk/memory acquisition disabled without "
            "explicit authorization."
        ),
        "sample_records": [
            {"host": "sim-cbs-node-01", "event": f"{adp}_SYNTHETIC_ENTRY", "status": "OBSERVED"}
        ],
    }
    return register_forensic_evidence(
        db,
        raw_bytes=json.dumps(fixture_payload, indent=2).encode("utf-8"),
        file_name=f"{adp.lower()}_fixture.json",
        evidence_type=f"ADAPTER_{adp}",
        original_source=adp,
        collection_method="SYNTHETIC_FIXTURE_ADAPTER",
        collector_user_id=actor_user_id,
        collector_identity=actor_identity,
        incident_id=incident_id,
    )


def build_incident_forensic_timeline(db: Session, *, incident_id: str) -> list[dict[str, Any]]:
    """Combine Phase 7 investigation timeline + Phase 8 SOAR, approvals & forensic custody."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")

    entries: list[dict[str, Any]] = []

    def _norm_ts(dt: datetime) -> datetime:
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)

    if inc.investigation_id:
        p7_tl = (
            db.execute(
                select(InvestigationTimeline).where(
                    InvestigationTimeline.investigation_id == inc.investigation_id
                )
            )
            .scalars()
            .all()
        )
        for row in p7_tl:
            ts = _norm_ts(row.occurred_at)
            entries.append(
                {
                    "timestamp_utc": ts.isoformat(),
                    "source_module": row.source_module,
                    "stage": row.stage_label,
                    "description": row.observed_activity,
                    "observed": not row.is_inferred_stage,
                    "evidence_ref": row.evidence_ref,
                }
            )

    soar_runs = (
        db.execute(select(SoarExecution).where(SoarExecution.incident_id == inc.id)).scalars().all()
    )
    for run in soar_runs:
        ts = _norm_ts(run.created_at)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "source_module": "SOAR_ENGINE",
                "stage": f"PLAYBOOK_{run.status}",
                "description": f"{run.execution_code}: {run.playbook_code} ({run.trigger_source})",
                "observed": True,
                "evidence_ref": run.execution_code,
            }
        )

    reqs = (
        db.execute(select(ResponseActionRequest).where(ResponseActionRequest.incident_id == inc.id))
        .scalars()
        .all()
    )
    for rq in reqs:
        ts = _norm_ts(rq.created_at)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "source_module": "RESPONSE_CONTROL",
                "stage": f"RESPONSE_{rq.status}",
                "description": f"{rq.request_code}: {rq.action_type} (simulated={rq.is_simulated})",
                "observed": True,
                "evidence_ref": rq.request_code,
            }
        )

    evs = (
        db.execute(select(ForensicEvidence).where(ForensicEvidence.incident_id == inc.id))
        .scalars()
        .all()
    )
    for ev in evs:
        ts = _norm_ts(ev.acquired_at)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "source_module": "FORENSICS_VAULT",
                "stage": "EVIDENCE_ACQUIRED",
                "description": (
                    f"{ev.evidence_code} ({ev.file_name}) SHA-256={ev.sha256_hash[:16]}..."
                ),
                "observed": True,
                "evidence_ref": ev.evidence_code,
            }
        )

    entries.sort(key=lambda x: x["timestamp_utc"])
    return entries
