"""Durable DB-backed asynchronous job queue with leases, retries, backoff, and DLQ."""

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.enterprise_grc import AsyncBackgroundJob

logger = get_logger("bankshield.job_worker")

class _SimulatedJobError(RuntimeError):
    """Explicit controlled simulation error allowed only in isolated test mode."""

SUPPORTED_ASYNC_JOB_TYPES: frozenset[str] = frozenset(
    {
        "SIEM_DETECTION",
        "CORRELATION_CYCLE",
        "GRAPH_SYNC",
        "COMPLIANCE_EVIDENCE",
        "THREAT_INTEL_ENRICH",
        "ML_RETRAIN",
        "BACKUP_PREP",
        "NOTIFICATION_DISPATCH",
    }
)


def enqueue_background_job(
    db: Session,
    *,
    job_type: str,
    payload: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
    max_retries: int = 3,
    actor_user_id: str | None = None,
) -> AsyncBackgroundJob:
    jtype = job_type.upper().strip()
    if jtype not in SUPPORTED_ASYNC_JOB_TYPES:
        raise ValueError(f"Unsupported async job type '{jtype}'.")

    idem = (idempotency_key or f"job-{uuid.uuid4().hex[:16]}").strip()
    existing = db.execute(
        select(AsyncBackgroundJob).where(AsyncBackgroundJob.idempotency_key == idem)
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    job = AsyncBackgroundJob(
        job_code=f"BGJ-{uuid.uuid4().hex[:8].upper()}",
        job_type=jtype,
        idempotency_key=idem,
        payload_json=json.dumps(payload or {}, sort_keys=True),
        status="PENDING",
        progress_pct=0,
        retry_count=0,
        max_retries=max(0, min(10, max_retries)),
        backoff_seconds=5,
        next_retry_at=utc_now(),
        created_by_user_id=actor_user_id,
    )
    db.add(job)
    db.flush()
    return job


def cancel_background_job(db: Session, *, job_id: str) -> AsyncBackgroundJob:
    job = db.get(AsyncBackgroundJob, job_id)
    if job is None:
        raise ValueError("Background job not found.")
    if job.status in {"COMPLETED", "DEAD_LETTER", "CANCELLED"}:
        return job
    job.status = "CANCELLED"
    job.completed_at = utc_now()
    db.flush()
    return job


def _execute_job_payload(db: Session, job: AsyncBackgroundJob) -> dict[str, Any]:
    payload = json.loads(job.payload_json or "{}")
    if payload.get("simulate_error") and get_settings().app_env.lower() == "testing":
        raise _SimulatedJobError(str(payload.get("simulate_error"))[:200])

    jtype = job.job_type
    if jtype == "SIEM_DETECTION":
        from app.siem.rule_engine import run_detection_pipeline

        return run_detection_pipeline(
            db, batch_limit=int(payload.get("batch_limit", 500)), mode="LIVE"
        )
    if jtype == "CORRELATION_CYCLE":
        from app.correlation.correlation_engine import run_correlation_cycle

        return run_correlation_cycle(db, limit=int(payload.get("limit", 250)))
    if jtype == "GRAPH_SYNC":
        from app.graph.ingestion import sync_graph_from_banking_and_siem

        return sync_graph_from_banking_and_siem(
            db, full_rebuild=bool(payload.get("full_rebuild", False))
        )
    if jtype == "COMPLIANCE_EVIDENCE":
        from app.enterprise.compliance_grc import collect_compliance_evidence

        return collect_compliance_evidence(
            db, collector_email=str(payload.get("collector_email", "worker@bankshield.local"))
        )
    if jtype == "THREAT_INTEL_ENRICH":
        from app.security_analytics.threat_intel_feeds import (
            ensure_default_ti_sources_and_indicators,
        )

        return ensure_default_ti_sources_and_indicators(db)
    if jtype == "ML_RETRAIN":
        from app.fraud.model_lifecycle import train_and_evaluate_suite

        return train_and_evaluate_suite(
            db,
            profile=str(payload.get("profile", "micro")),
            seed=int(payload.get("seed", 20261241)),
        )
    if jtype == "BACKUP_PREP":
        from app.enterprise.observability_dr_devsecops import create_encrypted_backup

        b_job, art = create_encrypted_backup(
            db,
            actor_user_id=str(job.created_by_user_id or "worker"),
            actor_email=str(payload.get("actor_email", "worker@bankshield.local")),
            scope=str(payload.get("scope", "DB_AND_METADATA")),
        )
        return {"backup_code": b_job.backup_code, "size_bytes": art.size_bytes}
    return {"dispatched": True, "channel": payload.get("channel", "internal")}


def claim_and_run_pending_jobs(
    db: Session,
    *,
    worker_id: str = "worker-local-1",
    max_jobs: int = 10,
    lease_seconds: int = 120,
) -> dict[str, Any]:
    """Claim due or lease-expired background jobs, execute them safely with backoff/DLQ."""
    now = utc_now()
    due_jobs = (
        db.execute(
            select(AsyncBackgroundJob)
            .where(
                or_(
                    (AsyncBackgroundJob.status.in_(["PENDING", "FAILED"]))
                    & (AsyncBackgroundJob.next_retry_at <= now),
                    (AsyncBackgroundJob.status == "RUNNING")
                    & (AsyncBackgroundJob.lease_expires_at < now),
                )
            )
            .order_by(AsyncBackgroundJob.created_at.asc())
            .limit(max(1, min(50, max_jobs)))
        )
        .scalars()
        .all()
    )

    processed = 0
    succeeded = 0
    dead_lettered = 0
    retried = 0
    details: list[dict[str, Any]] = []

    for job in due_jobs:
        if job.status == "CANCELLED":
            continue
        job.status = "RUNNING"
        job.lease_owner = worker_id[:64]
        job.lease_expires_at = now + timedelta(seconds=max(10, lease_seconds))
        job.started_at = job.started_at or now
        job.progress_pct = 25
        db.flush()

        processed += 1
        try:
            res = _execute_job_payload(db, job)
            job.status = "COMPLETED"
            job.progress_pct = 100
            job.result_json = json.dumps(res, default=str)[:8000]
            job.completed_at = utc_now()
            job.lease_expires_at = None
            succeeded += 1
            details.append({"job_code": job.job_code, "status": "COMPLETED"})
        except _SimulatedJobError:
            job.retry_count += 1
            job.lease_expires_at = None
            sim_val = json.loads(job.payload_json or "{}").get("simulate_error")
            sim_reason = str(sim_val or "simulated error")[:200]
            if job.retry_count > job.max_retries:
                job.status = "DEAD_LETTER"
                job.dead_letter_reason = sim_reason
                job.completed_at = utc_now()
                dead_lettered += 1
                details.append(
                    {"job_code": job.job_code, "status": "DEAD_LETTER", "error": sim_reason}
                )
            else:
                delay = min(300, job.backoff_seconds * (2 ** (job.retry_count - 1)))
                job.status = "FAILED"
                job.next_retry_at = utc_now() + timedelta(seconds=delay)
                retried += 1
                details.append(
                    {"job_code": job.job_code, "status": "FAILED", "retry_in_s": delay}
                )
        except Exception as exc:
            logger.warning(
                "background_job_execution_failed",
                job_code=job.job_code,
                error=sanitize_exception_message(exc),
            )
            job.retry_count += 1
            job.lease_expires_at = None
            err_msg = f"Background job failed ({type(exc).__name__})."
            if job.retry_count > job.max_retries:
                job.status = "DEAD_LETTER"
                job.dead_letter_reason = err_msg
                job.completed_at = utc_now()
                dead_lettered += 1
                details.append(
                    {"job_code": job.job_code, "status": "DEAD_LETTER", "error": err_msg}
                )
            else:
                delay = min(300, job.backoff_seconds * (2 ** (job.retry_count - 1)))
                job.status = "FAILED"
                job.next_retry_at = utc_now() + timedelta(seconds=delay)
                retried += 1
                details.append(
                    {"job_code": job.job_code, "status": "FAILED", "retry_in_s": delay}
                )
        db.flush()

    return {
        "worker_id": worker_id,
        "processed": processed,
        "succeeded": succeeded,
        "retried": retried,
        "dead_lettered": dead_lettered,
        "details": details,
    }
