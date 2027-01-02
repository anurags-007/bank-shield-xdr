"""Hash-chained audit logging and integrity verification."""

import json
import threading
import time
import uuid
from typing import Any

from sqlalchemy import column, desc, select, table
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.security import canonical_sha256, utc_now
from app.models.governance import AuditLog

GENESIS_HASH = "0" * 64
_AUDIT_SEQ_LOCK = threading.Lock()


def _compute_entry_hash(
    *,
    sequence_no: int,
    prev_hash: str,
    actor_user_id: str | None,
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    ip_address: str,
    correlation_id: str,
    details_json: str,
    created_at_iso: str,
) -> str:
    return canonical_sha256(
        {
            "sequence_no": sequence_no,
            "prev_hash": prev_hash,
            "actor_user_id": actor_user_id,
            "actor_email": actor_email,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "ip_address": ip_address,
            "correlation_id": correlation_id,
            "details_json": details_json,
            "created_at_iso": created_at_iso,
        }
    )


def record_audit_log(
    db: Session,
    *,
    actor_user_id: str | None,
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: str = "-",
    outcome: str = "SUCCESS",
    ip_address: str = "127.0.0.1",
    correlation_id: str = "system",
    details: dict[str, Any] | None = None,
    org_id: str = "default-org",
) -> AuditLog:
    """Append a tamper-evident SHA-256 hash-chained audit entry."""
    now = utc_now()
    created_at_iso = now.isoformat()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)

    with _AUDIT_SEQ_LOCK:
        audit_cols = {c["name"] for c in sa_inspect(db.connection()).get_columns("audit_logs")}
        has_org_col = "org_id" in audit_cols
        audit_core = table(
            "audit_logs",
            column("id"),
            column("sequence_no"),
            column("actor_user_id"),
            column("actor_email"),
            column("action"),
            column("resource_type"),
            column("resource_id"),
            column("outcome"),
            column("ip_address"),
            column("correlation_id"),
            column("details_json"),
            column("prev_hash"),
            column("entry_hash"),
            column("created_at_iso"),
            column("created_at"),
        )
        for attempt in range(10):
            try:
                if has_org_col:
                    latest = db.execute(
                        select(AuditLog).order_by(desc(AuditLog.sequence_no)).limit(1)
                    ).scalar_one_or_none()
                    next_seq = 1 if latest is None else latest.sequence_no + 1
                    prev_hash = GENESIS_HASH if latest is None else latest.entry_hash
                else:
                    latest_row = db.execute(
                        select(audit_core.c.sequence_no, audit_core.c.entry_hash)
                        .order_by(desc(audit_core.c.sequence_no))
                        .limit(1)
                    ).first()
                    next_seq = 1 if latest_row is None else int(latest_row[0]) + 1
                    prev_hash = GENESIS_HASH if latest_row is None else str(latest_row[1])

                entry_hash = _compute_entry_hash(
                    sequence_no=next_seq,
                    prev_hash=prev_hash,
                    actor_user_id=actor_user_id,
                    actor_email=actor_email,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    ip_address=ip_address,
                    correlation_id=correlation_id,
                    details_json=details_json,
                    created_at_iso=created_at_iso,
                )

                entry_id = str(uuid.uuid4())
                entry = AuditLog(
                    id=entry_id,
                    org_id=org_id,
                    sequence_no=next_seq,
                    actor_user_id=actor_user_id,
                    actor_email=actor_email,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    ip_address=ip_address,
                    correlation_id=correlation_id,
                    details_json=details_json,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                    created_at_iso=created_at_iso,
                    created_at=now,
                )
                with db.begin_nested():
                    if has_org_col:
                        db.add(entry)
                        db.flush()
                    else:
                        db.execute(
                            audit_core.insert().values(
                                id=entry_id,
                                sequence_no=next_seq,
                                actor_user_id=actor_user_id,
                                actor_email=actor_email,
                                action=action,
                                resource_type=resource_type,
                                resource_id=resource_id,
                                outcome=outcome,
                                ip_address=ip_address,
                                correlation_id=correlation_id,
                                details_json=details_json,
                                prev_hash=prev_hash,
                                entry_hash=entry_hash,
                                created_at_iso=created_at_iso,
                                created_at=now,
                            )
                        )
                return entry
            except (IntegrityError, OperationalError):
                if attempt == 9:
                    raise
                time.sleep(0.01 * (attempt + 1))
        raise RuntimeError("Failed to append audit log entry after retries.")


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Verify full SHA-256 hash chain across all audit_logs rows."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.sequence_no.asc())).scalars().all()
    if not rows:
        return {
            "valid": True,
            "total_checked": 0,
            "broken_at_sequence": None,
            "reason": "No audit entries recorded yet.",
        }

    expected_prev = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        if row.sequence_no != expected_seq:
            return {
                "valid": False,
                "total_checked": expected_seq - 1,
                "broken_at_sequence": row.sequence_no,
                "reason": (
                    f"Sequence gap detected: expected {expected_seq}, found {row.sequence_no}."
                ),
            }
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_checked": expected_seq - 1,
                "broken_at_sequence": row.sequence_no,
                "reason": "Previous hash link mismatch.",
            }
        recomputed = _compute_entry_hash(
            sequence_no=row.sequence_no,
            prev_hash=row.prev_hash,
            actor_user_id=row.actor_user_id,
            actor_email=row.actor_email,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            ip_address=row.ip_address,
            correlation_id=row.correlation_id,
            details_json=row.details_json,
            created_at_iso=row.created_at_iso,
        )
        if recomputed != row.entry_hash:
            return {
                "valid": False,
                "total_checked": expected_seq - 1,
                "broken_at_sequence": row.sequence_no,
                "reason": "Entry hash mismatch (record contents modified).",
            }
        expected_prev = row.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "total_checked": len(rows),
        "broken_at_sequence": None,
        "reason": "All audit records verified cleanly against SHA-256 hash chain.",
    }
