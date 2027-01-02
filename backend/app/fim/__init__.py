"""Read-only File Integrity Monitoring (FIM) engine with Rust SHA-256 & debouncing."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import stat
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.logging import get_logger
from app.core.security import canonical_sha256, utc_now
from app.models.fim import FimBaselineEntry, FimChangeEvent, FimPolicy
from app.siem.normalizer import sanitize_text
from app.siem.rust_bridge import sha256_file_rust

logger = get_logger("bankshield.fim")

MAX_FIM_FILE_BYTES = 32 * 1024 * 1024
MAX_FIM_SCAN_FILES = 2000

_CRITICAL_EXTENSIONS = (".exe", ".dll", ".ps1", ".sh", ".conf", ".key", ".pem", ".yml", ".yaml")
_CRITICAL_PATH_TOKENS = ("sshd_config", "sudoers", "shadow", "passwd", "sam", "system32")


def _should_exclude(path_str: str, exclusions: list[str]) -> bool:
    norm_path = path_str.replace("\\", "/")
    base = os.path.basename(norm_path)
    for pat in exclusions:
        p = str(pat).strip()
        if not p:
            continue
        if fnmatch.fnmatch(base, p) or fnmatch.fnmatch(norm_path, p):
            return True
    return False


def _hash_file_readonly(path: Path) -> tuple[str, int, str, str]:
    """Read-only SHA-256 + metadata capture via Rust streaming hasher (fallback Python)."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("Skipping non-regular or symlink file.")
    if st.st_size > MAX_FIM_FILE_BYTES:
        raise ValueError("File exceeds max FIM hash limit.")

    digest = sha256_file_rust(str(path), max_bytes=MAX_FIM_FILE_BYTES)
    if digest is None:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()

    mode_str = oct(stat.S_IMODE(st.st_mode))
    owner_str = f"uid:{getattr(st, 'st_uid', 0)}"
    return digest, int(st.st_size), mode_str, owner_str


def classify_fim_severity(file_path: str, change_type: str) -> str:
    low = file_path.lower()
    is_critical_asset = any(low.endswith(ext) for ext in _CRITICAL_EXTENSIONS) or any(
        tok in low for tok in _CRITICAL_PATH_TOKENS
    )
    if is_critical_asset and change_type in {"MODIFIED", "DELETED", "PERMISSION_CHANGE"}:
        return "CRITICAL"
    if change_type in {"DELETED", "PERMISSION_CHANGE", "OWNER_CHANGE"}:
        return "HIGH"
    if change_type == "MODIFIED":
        return "HIGH"
    return "MEDIUM"


def scan_paths_readonly(
    watch_paths: list[str], exclusions: list[str], *, max_files: int = MAX_FIM_SCAN_FILES
) -> dict[str, dict[str, Any]]:
    """Scan local filesystem roots cleanly in read-only mode without mutating files."""
    snapshots: dict[str, dict[str, Any]] = {}
    for root_raw in watch_paths:
        root_str = str(root_raw).strip()
        if not root_str:
            continue
        root = Path(root_str).resolve()
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else []
        if root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [
                    d
                    for d in dirnames
                    if not _should_exclude(str(Path(dirpath) / d), exclusions)
                ]
                for fn in filenames:
                    candidates.append(Path(dirpath) / fn)
                    if len(candidates) >= max_files:
                        break
                if len(candidates) >= max_files:
                    break
        for fp in candidates[:max_files]:
            fp_str = str(fp)
            if _should_exclude(fp_str, exclusions):
                continue
            try:
                sha, sz, mode_str, owner_str = _hash_file_readonly(fp)
            except (OSError, ValueError) as exc:
                logger.debug("fim_skip_unreadable", error_type=type(exc).__name__)
                continue
            snapshots[fp_str] = {
                "file_path": fp_str,
                "sha256_hash": sha,
                "file_size_bytes": sz,
                "file_mode": mode_str,
                "owner_identity": owner_str,
            }
    return snapshots


def _record_debounced_change(
    db: Session,
    *,
    policy: FimPolicy,
    hostname: str,
    file_path: str,
    change_type: str,
    prev_sha: str | None,
    new_sha: str | None,
    prev_mode: str | None,
    new_mode: str | None,
    prev_owner: str | None,
    new_owner: str | None,
    correlation_id: str,
) -> tuple[FimChangeEvent, bool]:
    now = utc_now()
    dedup_key = canonical_sha256(
        {
            "policy_id": policy.id,
            "hostname": hostname,
            "file_path": file_path,
            "change_type": change_type,
        }
    )
    window_start = now - timedelta(seconds=max(5, policy.debounce_seconds))
    recent = db.execute(
        select(FimChangeEvent)
        .where(
            FimChangeEvent.dedup_key == dedup_key,
            FimChangeEvent.status == "OPEN",
        )
        .order_by(FimChangeEvent.last_seen_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    if recent is not None:
        last_utc = (
            recent.last_seen_at.replace(tzinfo=UTC)
            if recent.last_seen_at.tzinfo is None
            else recent.last_seen_at.astimezone(UTC)
        )
        if last_utc >= window_start:
            recent.occurrence_count += 1
            recent.last_seen_at = now
            recent.new_sha256 = new_sha
            recent.new_mode = new_mode
            recent.new_owner = new_owner
            return recent, True

    sev = classify_fim_severity(file_path, change_type)
    evt_row = FimChangeEvent(
        policy_id=policy.id,
        hostname=sanitize_text(hostname, 128),
        file_path=sanitize_text(file_path, 400),
        change_type=change_type,
        prev_sha256=prev_sha,
        new_sha256=new_sha,
        prev_mode=prev_mode,
        new_mode=new_mode,
        prev_owner=prev_owner,
        new_owner=new_owner,
        severity=sev,
        status="OPEN",
        dedup_key=dedup_key,
        occurrence_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(evt_row)
    db.flush()

    emit_security_event(
        db,
        event_type="FILE_INTEGRITY_ALERT",
        category="ENDPOINT",
        severity=sev,
        summary=f"FIM {change_type}: {file_path} on {hostname}",
        correlation_id=correlation_id,
        is_synthetic=False,
        metadata={
            "fim_event_id": evt_row.id,
            "change_type": change_type,
            "file_path": file_path,
            "hostname": hostname,
            "prev_sha256": prev_sha,
            "new_sha256": new_sha,
            "mitre_technique": "T1565",
        },
    )
    return evt_row, False


def execute_fim_policy_scan(
    db: Session,
    *,
    policy: FimPolicy,
    hostname: str,
    actor_user_id: str | None = None,
    correlation_id: str = "fim-scan",
    initialize_baseline_if_empty: bool = True,
) -> dict[str, Any]:
    """Run read-only FIM scan on policy watch_paths, initializing baseline or recording diffs."""
    watch_paths = json.loads(policy.watch_paths_json or "[]")
    exclusions = json.loads(policy.exclusions_json or "[]")
    current = scan_paths_readonly(watch_paths, exclusions)

    existing_rows = (
        db.execute(
            select(FimBaselineEntry).where(
                FimBaselineEntry.policy_id == policy.id,
                FimBaselineEntry.hostname == hostname,
            )
        )
        .scalars()
        .all()
    )
    base_map = {r.file_path: r for r in existing_rows}

    if not base_map and initialize_baseline_if_empty:
        now = utc_now()
        init_status = "PENDING_APPROVAL" if policy.require_baseline_approval else "APPROVED"
        for fp, meta in current.items():
            db.add(
                FimBaselineEntry(
                    policy_id=policy.id,
                    hostname=hostname,
                    file_path=fp,
                    sha256_hash=meta["sha256_hash"],
                    file_size_bytes=meta["file_size_bytes"],
                    file_mode=meta["file_mode"],
                    owner_identity=meta["owner_identity"],
                    approval_status=init_status,
                    baseline_version=1,
                    approved_by_user_id=(actor_user_id if init_status == "APPROVED" else None),
                    approved_at=(now if init_status == "APPROVED" else None),
                )
            )
        db.flush()
        return {
            "policy_id": policy.id,
            "hostname": hostname,
            "baseline_initialized": True,
            "files_scanned": len(current),
            "changes_detected": 0,
            "debounced_count": 0,
        }

    created_alerts = 0
    debounced = 0
    for fp, base in base_map.items():
        if _should_exclude(fp, exclusions):
            continue
        cur = current.get(fp)
        if cur is None:
            _, is_dup = _record_debounced_change(
                db,
                policy=policy,
                hostname=hostname,
                file_path=fp,
                change_type="DELETED",
                prev_sha=base.sha256_hash,
                new_sha=None,
                prev_mode=base.file_mode,
                new_mode=None,
                prev_owner=base.owner_identity,
                new_owner=None,
                correlation_id=correlation_id,
            )
            debounced += 1 if is_dup else 0
            created_alerts += 0 if is_dup else 1
            continue

        if cur["sha256_hash"] != base.sha256_hash:
            _, is_dup = _record_debounced_change(
                db,
                policy=policy,
                hostname=hostname,
                file_path=fp,
                change_type="MODIFIED",
                prev_sha=base.sha256_hash,
                new_sha=cur["sha256_hash"],
                prev_mode=base.file_mode,
                new_mode=cur["file_mode"],
                prev_owner=base.owner_identity,
                new_owner=cur["owner_identity"],
                correlation_id=correlation_id,
            )
            debounced += 1 if is_dup else 0
            created_alerts += 0 if is_dup else 1
        elif cur["file_mode"] != base.file_mode:
            _, is_dup = _record_debounced_change(
                db,
                policy=policy,
                hostname=hostname,
                file_path=fp,
                change_type="PERMISSION_CHANGE",
                prev_sha=base.sha256_hash,
                new_sha=cur["sha256_hash"],
                prev_mode=base.file_mode,
                new_mode=cur["file_mode"],
                prev_owner=base.owner_identity,
                new_owner=cur["owner_identity"],
                correlation_id=correlation_id,
            )
            debounced += 1 if is_dup else 0
            created_alerts += 0 if is_dup else 1
        elif cur["owner_identity"] != base.owner_identity:
            _, is_dup = _record_debounced_change(
                db,
                policy=policy,
                hostname=hostname,
                file_path=fp,
                change_type="OWNER_CHANGE",
                prev_sha=base.sha256_hash,
                new_sha=cur["sha256_hash"],
                prev_mode=base.file_mode,
                new_mode=cur["file_mode"],
                prev_owner=base.owner_identity,
                new_owner=cur["owner_identity"],
                correlation_id=correlation_id,
            )
            debounced += 1 if is_dup else 0
            created_alerts += 0 if is_dup else 1

    for fp, cur in current.items():
        if fp not in base_map:
            _, is_dup = _record_debounced_change(
                db,
                policy=policy,
                hostname=hostname,
                file_path=fp,
                change_type="CREATED",
                prev_sha=None,
                new_sha=cur["sha256_hash"],
                prev_mode=None,
                new_mode=cur["file_mode"],
                prev_owner=None,
                new_owner=cur["owner_identity"],
                correlation_id=correlation_id,
            )
            debounced += 1 if is_dup else 0
            created_alerts += 0 if is_dup else 1

    db.flush()
    return {
        "policy_id": policy.id,
        "hostname": hostname,
        "baseline_initialized": False,
        "files_scanned": len(current),
        "changes_detected": created_alerts,
        "debounced_count": debounced,
    }


def approve_fim_change_as_baseline(
    db: Session,
    *,
    event: FimChangeEvent,
    approver_user_id: str,
    approver_email: str,
    correlation_id: str = "fim-approve",
) -> FimChangeEvent:
    """Promote an observed change into the approved baseline cleanly (never edits disk files)."""
    now = utc_now()
    entry = db.execute(
        select(FimBaselineEntry).where(
            FimBaselineEntry.policy_id == event.policy_id,
            FimBaselineEntry.hostname == event.hostname,
            FimBaselineEntry.file_path == event.file_path,
        )
    ).scalar_one_or_none()

    if event.change_type == "DELETED":
        if entry is not None:
            db.delete(entry)
    elif entry is None:
        if event.policy_id and event.new_sha256:
            db.add(
                FimBaselineEntry(
                    policy_id=event.policy_id,
                    hostname=event.hostname,
                    file_path=event.file_path,
                    sha256_hash=event.new_sha256,
                    file_size_bytes=0,
                    file_mode=event.new_mode or "0600",
                    owner_identity=event.new_owner or "system",
                    approval_status="APPROVED",
                    baseline_version=1,
                    approved_by_user_id=approver_user_id,
                    approved_at=now,
                )
            )
    else:
        if event.new_sha256:
            entry.sha256_hash = event.new_sha256
        if event.new_mode:
            entry.file_mode = event.new_mode
        if event.new_owner:
            entry.owner_identity = event.new_owner
        entry.approval_status = "APPROVED"
        entry.baseline_version += 1
        entry.approved_by_user_id = approver_user_id
        entry.approved_at = now

    event.status = "BASELINE_APPROVED"
    event.approved_by_user_id = approver_user_id
    record_audit_log(
        db,
        actor_user_id=approver_user_id,
        actor_email=approver_email,
        action="FIM_BASELINE_APPROVED",
        resource_type="fim_change_event",
        resource_id=event.id,
        outcome="SUCCESS",
        correlation_id=correlation_id,
        details={
            "file_path": event.file_path,
            "hostname": event.hostname,
            "change_type": event.change_type,
        },
    )
    db.flush()
    return event
