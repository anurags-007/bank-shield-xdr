"""SIEM Event Ingestion Pipeline: validation, dedup, TI enrichment, dead-lettering."""

import json
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.core.telemetry_metrics import (
    EVENTS_ACCEPTED,
    EVENTS_REJECTED,
    record_indexing_timing,
)
from app.distributed.opensearch_store import enqueue_or_index_events
from app.models.siem import DeadLetterEvent, EventIngestionBatch, EventSource
from app.models.telemetry import SecurityEvent
from app.siem.normalizer import normalize_event, sanitize_text
from app.siem.stream import broadcaster
from app.siem.threat_intel import enrich_event_dict_with_ti, load_active_indicator_map


def _upsert_event_source(db: Session, source_name: str, source_type: str, count: int) -> None:
    if count <= 0:
        return
    src = db.execute(
        select(EventSource).where(EventSource.source_name == source_name)
    ).scalar_one_or_none()
    now = utc_now()
    if src is None:
        db.add(
            EventSource(
                source_name=source_name,
                source_type=source_type,
                status="ACTIVE",
                events_ingested=count,
                last_event_at=now,
            )
        )
    else:
        src.events_ingested += count
        src.last_event_at = now
        src.status = "ACTIVE"


def ingest_events_batch(
    db: Session,
    *,
    raw_events: list[dict[str, Any]],
    source_name: str = "external-collector",
    correlation_id: str = "ingest",
    org_id: str = "default-org",
) -> dict[str, Any]:
    """Validate, normalize, deduplicate, enrich, and store a batch of security events."""
    t0 = time.perf_counter()
    ti_map = load_active_indicator_map(db)

    # Pre-collect candidate hashes for fast O(1) duplicate check
    normalized_candidates: list[dict[str, Any]] = []
    rejected_count = 0
    seen_in_batch: set[str] = set()
    duplicate_count = 0

    for item in raw_events:
        try:
            scoped_item = dict(item)
            scoped_item["org_id"] = org_id
            norm = normalize_event(scoped_item, default_source_name=source_name)
            norm = enrich_event_dict_with_ti(norm, ti_map)
        except Exception as exc:
            rejected_count += 1
            EVENTS_REJECTED.labels(reason="normalization_error").inc()
            db.add(
                DeadLetterEvent(
                    source_name=sanitize_text(source_name, 100),
                    raw_payload=json.dumps(item, default=str)[:8000],
                    error_reason=sanitize_text(str(exc), 250),
                    retry_count=0,
                    correlation_id=correlation_id,
                )
            )
            continue

        d_hash = norm["dedup_hash"]
        if d_hash in seen_in_batch:
            duplicate_count += 1
            continue
        seen_in_batch.add(d_hash)
        normalized_candidates.append(norm)

    existing_hashes: set[str] = set()
    if normalized_candidates:
        cand_hashes = [c["dedup_hash"] for c in normalized_candidates]
        for idx in range(0, len(cand_hashes), 500):
            chunk = cand_hashes[idx : idx + 500]
            rows = (
                db.execute(
                    select(SecurityEvent.dedup_hash).where(
                        SecurityEvent.org_id == org_id,
                        SecurityEvent.dedup_hash.in_(chunk),
                    )
                )
                .scalars()
                .all()
            )
            existing_hashes.update(h for h in rows if h)

    accepted_events: list[SecurityEvent] = []
    source_counts: dict[str, tuple[str, int]] = {}

    for norm in normalized_candidates:
        if norm["dedup_hash"] in existing_hashes:
            duplicate_count += 1
            continue

        evt = SecurityEvent(
            org_id=org_id,
            schema_version=norm["schema_version"],
            event_type=norm["event_type"],
            category=norm["category"],
            severity=norm["severity"],
            actor_user_id=norm["actor_user_id"],
            customer_id=norm["customer_id"],
            bank_account_id=norm["bank_account_id"],
            transaction_id=norm["transaction_id"],
            device_id=norm["device_id"],
            ip_address=norm["ip_address"],
            destination_ip=norm["destination_ip"],
            employee_id=norm["employee_id"],
            session_id=norm["session_id"],
            hostname=norm["hostname"],
            process_name=norm["process_name"],
            rule_id=norm["rule_id"],
            correlation_id=norm["correlation_id"],
            summary=norm["summary"],
            metadata_json=norm["metadata_json"],
            source_type=norm["source_type"],
            source_name=norm["source_name"],
            event_action=norm["event_action"],
            event_outcome=norm["event_outcome"],
            ingestion_timestamp=norm["ingestion_timestamp"],
            occurred_at=norm["occurred_at"],
            is_synthetic=norm["is_synthetic"],
            synthetic_label=norm["synthetic_label"],
            dedup_hash=norm["dedup_hash"],
            raw_event_reference=norm["raw_event_reference"],
            ocsf_class_uid=norm.get("ocsf_class_uid"),
            ocsf_category_uid=norm.get("ocsf_category_uid"),
            ocsf_version=norm.get("ocsf_version"),
            ocsf_json=norm.get("ocsf_json"),
        )
        db.add(evt)
        accepted_events.append(evt)
        s_name = norm["source_name"]
        prev_cnt = source_counts[s_name][1] if s_name in source_counts else 0
        source_counts[s_name] = (norm["source_type"], prev_cnt + 1)

    db.flush()

    for s_name, (s_type, cnt) in source_counts.items():
        _upsert_event_source(db, s_name, s_type, cnt)

    batch = EventIngestionBatch(
        source_name=sanitize_text(source_name, 100),
        total_received=len(raw_events),
        accepted_count=len(accepted_events),
        duplicate_count=duplicate_count,
        rejected_count=rejected_count,
        status="COMPLETED" if rejected_count == 0 else "PARTIAL_WITH_DLQ",
        correlation_id=correlation_id,
    )
    db.add(batch)
    idx_t0 = time.perf_counter()
    enqueue_or_index_events(db, accepted_events)
    record_indexing_timing((time.perf_counter() - idx_t0) * 1000.0)
    db.commit()
    if accepted_events:
        EVENTS_ACCEPTED.labels(org_id=org_id).inc(len(accepted_events))

    for evt in accepted_events[:10]:
        broadcaster.publish_sync(
            "security_event",
            {
                "id": evt.id,
                "event_type": evt.event_type,
                "severity": evt.severity,
                "category": evt.category,
                "summary": evt.summary,
                "occurred_at": evt.occurred_at.isoformat(),
            },
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "batch_id": batch.id,
        "total_received": len(raw_events),
        "accepted_count": len(accepted_events),
        "duplicate_count": duplicate_count,
        "rejected_count": rejected_count,
        "accepted_event_ids": [e.id for e in accepted_events],
        "normalization_latency_ms": elapsed_ms,
    }
