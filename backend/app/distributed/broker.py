"""Optional NATS JetStream broker status, health probing, and dead-letter replay bridge."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.models.siem import DeadLetterEvent
from app.models.telemetry import SecurityEvent

logger = get_logger("bankshield.distributed.broker")


def _nats_monitoring_url(nats_url: str) -> str | None:
    """Derive NATS monitoring HTTP URL only for safe loopback/private lab hostnames."""
    parsed = urlparse(nats_url.strip())
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    override = os.getenv("NATS_MONITORING_URL", "").strip()
    if override:
        p = urlparse(override)
        if p.scheme in {"http", "https"} and (p.hostname or "").lower() in {
            "127.0.0.1",
            "localhost",
            "nats",
        }:
            return override.rstrip("/")
    if host in {"127.0.0.1", "localhost", "nats"}:
        return f"http://{host}:8222"
    return None


def get_broker_status(db: Session) -> dict[str, Any]:
    """Return honest broker operational state (NOT_CONFIGURED, OFFLINE, DEGRADED, LIVE)."""
    settings = get_settings()
    nats_url = (settings.nats_url or "").strip()
    dlq_db_count = int(
        db.execute(select(func.count(DeadLetterEvent.id))).scalar_one() or 0
    )

    if not nats_url:
        return {
            "backend": "DIRECT_PROFILE_A",
            "state": "NOT_CONFIGURED",
            "nats_url": None,
            "stream_name": settings.nats_stream_name,
            "stream_msgs": 0,
            "stream_bytes": 0,
            "consumer_count": 0,
            "dlq_msgs": dlq_db_count,
            "delivery_semantics": "direct_local_wal_spool",
            "detail": (
                "NATS JetStream not configured; direct Profile A ingestion & disk WAL active."
            ),
        }

    mon_url = _nats_monitoring_url(nats_url)
    if mon_url is None:
        return {
            "backend": "NATS_JETSTREAM",
            "state": "DEGRADED",
            "nats_url": "configured",
            "stream_name": settings.nats_stream_name,
            "stream_msgs": 0,
            "stream_bytes": 0,
            "consumer_count": 0,
            "dlq_msgs": dlq_db_count,
            "delivery_semantics": "at_least_once",
            "detail": "External NATS monitoring host blocked or disabled.",
        }

    try:
        with httpx.Client(timeout=2.5, follow_redirects=False, trust_env=False) as client:
            resp = client.get(f"{mon_url}/jsz?streams=true")
            if resp.status_code != 200:
                return {
                    "backend": "NATS_JETSTREAM",
                    "state": "DEGRADED",
                    "nats_url": "configured",
                    "stream_name": settings.nats_stream_name,
                    "stream_msgs": 0,
                    "stream_bytes": 0,
                    "consumer_count": 0,
                    "dlq_msgs": dlq_db_count,
                    "delivery_semantics": "at_least_once",
                    "detail": f"NATS monitoring returned HTTP {resp.status_code}",
                }
            jsz = resp.json()
            stream_msgs = 0
            stream_bytes = 0
            consumers = 0
            dlq_msgs = dlq_db_count
            for acc in jsz.get("account_details") or []:
                for st in acc.get("stream_detail") or []:
                    name = st.get("name", "")
                    state_obj = st.get("state") or {}
                    if name == settings.nats_stream_name:
                        stream_msgs = int(state_obj.get("messages", 0))
                        stream_bytes = int(state_obj.get("bytes", 0))
                        consumers = int(state_obj.get("consumer_count", 0))
                    elif name == settings.nats_dlq_stream_name:
                        dlq_msgs += int(state_obj.get("messages", 0))
            return {
                "backend": "NATS_JETSTREAM",
                "state": "LIVE",
                "nats_url": "configured",
                "stream_name": settings.nats_stream_name,
                "stream_msgs": stream_msgs,
                "stream_bytes": stream_bytes,
                "consumer_count": consumers,
                "dlq_msgs": dlq_msgs,
                "delivery_semantics": "at_least_once",
                "detail": "NATS JetStream live and serving durable consumer groups.",
            }
    except Exception as exc:
        logger.warning(
            "nats_broker_probe_failed",
            extra={"detail": sanitize_exception_message(exc)},
        )
        return {
            "backend": "NATS_JETSTREAM",
            "state": "OFFLINE",
            "nats_url": "configured",
            "stream_name": settings.nats_stream_name,
            "stream_msgs": 0,
            "stream_bytes": 0,
            "consumer_count": 0,
            "dlq_msgs": dlq_db_count,
            "delivery_semantics": "at_least_once",
            "detail": "Broker unreachable or monitoring probe failed.",
        }


def replay_dead_letter_events(
    db: Session, *, org_id: str, limit: int = 50
) -> dict[str, Any]:
    """Safely inspect/re-drive bounded DLQ records without duplicating existing events."""
    import json

    from app.siem.ingestion import ingest_events_batch

    rows = (
        db.execute(
            select(DeadLetterEvent)
            .order_by(DeadLetterEvent.created_at.desc())
            .limit(max(1, min(limit, 200)))
        )
        .scalars()
        .all()
    )
    replayed = 0
    deduped = 0
    failed = 0
    for dlq in rows:
        try:
            raw = json.loads(dlq.raw_payload)
            if not isinstance(raw, dict):
                failed += 1
                continue
            res = ingest_events_batch(
                db,
                raw_events=[raw],
                source_name=dlq.source_name,
                correlation_id=dlq.correlation_id,
                org_id=org_id,
            )
            replayed += int(res.get("accepted_count", 0))
            deduped += int(res.get("duplicate_count", 0))
            if res.get("accepted_count", 0) > 0 or res.get("duplicate_count", 0) > 0:
                db.delete(dlq)
        except Exception:
            failed += 1
    db.commit()
    total_events = int(
        db.execute(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.org_id == org_id)
        ).scalar_one()
        or 0
    )
    return {
        "replayed": replayed,
        "deduplicated": deduped,
        "failed": failed,
        "org_events_total": total_events,
    }
