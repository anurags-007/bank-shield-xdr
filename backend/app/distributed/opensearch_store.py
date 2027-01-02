"""Optional OpenSearch time-based event store with outbox recovery & Profile A SQL fallback."""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.distributed import SearchIndexOutbox
from app.models.telemetry import SecurityEvent
from app.siem.adapters import _validate_siem_endpoint

logger = get_logger("bankshield.distributed.opensearch")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9-]")


def sanitize_index_org_segment(org_id: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("-", (org_id or "default-org").lower()).strip("-")
    return (cleaned or "default-org")[:48]


def build_daily_index_name(
    org_id: str,
    occurred_at: datetime | None = None,
    prefix: str = "bsx-events",
) -> str:
    dt = occurred_at or datetime.now(UTC)
    return f"{prefix}-{sanitize_index_org_segment(org_id)}-{dt.strftime('%Y.%m.%d')}"


def build_ism_lifecycle_policy(retention_days: int = 90) -> dict[str, Any]:
    """Build OpenSearch Index State Management policy: hot -> warm -> delete lifecycle."""
    hot_days = max(1, min(7, retention_days // 4))
    return {
        "policy": {
            "description": "BANK-SHIELD XDR hot/warm/delete telemetry index retention lifecycle",
            "default_state": "hot",
            "states": [
                {
                    "name": "hot",
                    "actions": [],
                    "transitions": [
                        {
                            "state_name": "warm",
                            "conditions": {"min_index_age": f"{hot_days}d"},
                        }
                    ],
                },
                {
                    "name": "warm",
                    "actions": [{"read_only": {}}, {"replica_count": {"number_of_replicas": 0}}],
                    "transitions": [
                        {
                            "state_name": "delete",
                            "conditions": {"min_index_age": f"{retention_days}d"},
                        }
                    ],
                },
                {
                    "name": "delete",
                    "actions": [{"delete": {}}],
                    "transitions": [],
                },
            ],
            "ism_template": [{"index_patterns": ["bsx-events-*"], "priority": 100}],
        }
    }


def _opensearch_client_and_base() -> tuple[httpx.Client, str] | tuple[None, str]:
    settings = get_settings()
    raw_url = (settings.opensearch_url or "").strip()
    if not raw_url:
        return None, "NOT_CONFIGURED"
    ok, reason, _is_loop, safe_base = _validate_siem_endpoint(raw_url)
    if not ok or not safe_base:
        return None, f"BLOCKED_SSRF: {reason}"
    verify: bool | str = True
    if settings.opensearch_ca_cert.strip():
        verify = settings.opensearch_ca_cert.strip()
    auth = (
        (settings.opensearch_user, settings.opensearch_password)
        if settings.opensearch_user
        else None
    )
    client = httpx.Client(
        base_url=safe_base,
        auth=auth,
        verify=verify,
        timeout=5.0,
        follow_redirects=False,
        trust_env=False,
    )
    return client, "OK"


def get_opensearch_status(db: Session) -> dict[str, Any]:
    settings = get_settings()
    pending_outbox = int(
        db.execute(
            select(func.count(SearchIndexOutbox.id)).where(
                SearchIndexOutbox.status != "INDEXED"
            )
        ).scalar_one()
        or 0
    )
    if not (settings.opensearch_url or "").strip():
        return {
            "backend": "LOCAL_SQL_FALLBACK",
            "state": "NOT_CONFIGURED",
            "index_prefix": settings.opensearch_index_prefix,
            "pending_outbox": pending_outbox,
            "docs_count": 0,
            "latency_ms": 0.0,
            "detail": "OPENSEARCH_URL not configured; using org-scoped RDBMS event search.",
        }
    client, state_msg = _opensearch_client_and_base()
    if client is None:
        return {
            "backend": "OPENSEARCH",
            "state": "DEGRADED",
            "index_prefix": settings.opensearch_index_prefix,
            "pending_outbox": pending_outbox,
            "docs_count": 0,
            "latency_ms": 0.0,
            "detail": state_msg,
        }
    t0 = time.perf_counter()
    try:
        with client:
            r = client.get("/_cluster/health")
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            if r.status_code != 200:
                return {
                    "backend": "OPENSEARCH",
                    "state": "DEGRADED",
                    "index_prefix": settings.opensearch_index_prefix,
                    "pending_outbox": pending_outbox,
                    "docs_count": 0,
                    "latency_ms": lat,
                    "detail": f"OpenSearch health returned HTTP {r.status_code}",
                }
            cnt_resp = client.get(f"/{settings.opensearch_index_prefix}-*/_count")
            docs = int(cnt_resp.json().get("count", 0)) if cnt_resp.status_code == 200 else 0
            return {
                "backend": "OPENSEARCH",
                "state": "LIVE",
                "cluster_status": r.json().get("status", "green"),
                "index_prefix": settings.opensearch_index_prefix,
                "pending_outbox": pending_outbox,
                "docs_count": docs,
                "latency_ms": lat,
                "detail": "OpenSearch connected with org-scoped daily indexes.",
            }
    except Exception as exc:
        logger.warning(
            "opensearch_health_probe_failed",
            extra={"detail": sanitize_exception_message(exc)},
        )
        return {
            "backend": "OPENSEARCH",
            "state": "OFFLINE",
            "index_prefix": settings.opensearch_index_prefix,
            "pending_outbox": pending_outbox,
            "docs_count": 0,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": "OpenSearch unreachable or health probe failed.",
        }


def enqueue_or_index_events(db: Session, events: list[SecurityEvent]) -> dict[str, Any]:
    """Index accepted events into OpenSearch when configured, queuing failed writes into outbox."""
    settings = get_settings()
    if not (settings.opensearch_url or "").strip() or not events:
        return {"indexed": 0, "queued_outbox": 0}

    docs: list[tuple[SecurityEvent, str, dict[str, Any]]] = []
    for ev in events:
        idx_name = build_daily_index_name(
            ev.org_id, ev.occurred_at, settings.opensearch_index_prefix
        )
        doc = {
            "event_id": ev.id,
            "org_id": ev.org_id,
            "schema_version": ev.schema_version,
            "event_type": ev.event_type,
            "category": ev.category,
            "severity": ev.severity,
            "source_type": ev.source_type,
            "source_name": ev.source_name,
            "ip_address": ev.ip_address,
            "hostname": ev.hostname,
            "process_name": ev.process_name,
            "ocsf_class_uid": ev.ocsf_class_uid,
            "summary": ev.summary,
            "@timestamp": ev.occurred_at.isoformat(),
        }
        docs.append((ev, idx_name, doc))

    client, _ = _opensearch_client_and_base()
    if client is not None:
        lines: list[str] = []
        for ev, idx_name, doc in docs:
            lines.append(json.dumps({"index": {"_index": idx_name, "_id": f"{ev.org_id}_{ev.id}"}}))
            lines.append(json.dumps(doc))
        ndjson = "\n".join(lines) + "\n"
        try:
            with client:
                resp = client.post(
                    "/_bulk",
                    content=ndjson,
                    headers={"Content-Type": "application/x-ndjson"},
                )
                if resp.status_code < 300 and not resp.json().get("errors"):
                    return {"indexed": len(docs), "queued_outbox": 0}
        except Exception as exc:
            err_msg = sanitize_exception_message(exc)
        else:
            err_msg = "OpenSearch bulk partial error"
    else:
        err_msg = "OpenSearch client unavailable"

    # Durable outbox recovery so indexing failures never cause silent loss
    for ev, idx_name, doc in docs:
        db.add(
            SearchIndexOutbox(
                org_id=ev.org_id,
                event_id=ev.id,
                index_name=idx_name,
                payload_json=json.dumps(doc),
                status="PENDING",
                retry_count=1,
                last_error=err_msg[:250],
            )
        )
    return {"indexed": 0, "queued_outbox": len(docs)}


def flush_opensearch_outbox(
    db: Session, *, org_id: str | None = None, limit: int = 100
) -> dict[str, int]:
    """Retry pending OpenSearch outbox entries cleanly."""
    client, _ = _opensearch_client_and_base()
    if client is None:
        return {"flushed": 0, "failed": 0}
    stmt = select(SearchIndexOutbox).where(SearchIndexOutbox.status != "INDEXED")
    if org_id:
        stmt = stmt.where(SearchIndexOutbox.org_id == org_id)
    rows = (
        db.execute(stmt.order_by(SearchIndexOutbox.created_at.asc()).limit(limit))
        .scalars()
        .all()
    )
    if not rows:
        return {"flushed": 0, "failed": 0}

    lines: list[str] = []
    for row in rows:
        lines.append(
            json.dumps({"index": {"_index": row.index_name, "_id": f"{row.org_id}_{row.event_id}"}})
        )
        lines.append(row.payload_json)
    ndjson = "\n".join(lines) + "\n"
    flushed, failed = 0, 0
    try:
        with client:
            resp = client.post(
                "/_bulk",
                content=ndjson,
                headers={"Content-Type": "application/x-ndjson"},
            )
            items = resp.json().get("items", []) if resp.status_code < 300 else []
            for idx, row in enumerate(rows):
                ok = idx < len(items) and items[idx].get("index", {}).get("status", 500) < 300
                if ok:
                    row.status = "INDEXED"
                    row.last_error = None
                    flushed += 1
                else:
                    row.retry_count += 1
                    row.status = "FAILED"
                    failed += 1
    except Exception as exc:
        err = sanitize_exception_message(exc)[:250]
        for row in rows:
            row.retry_count += 1
            row.last_error = err
            failed += 1
    db.commit()
    return {"flushed": flushed, "failed": failed}


def build_org_scoped_search_query(
    *,
    org_id: str,
    query_text: str = "",
    severity: str | None = None,
    source_type: str | None = None,
    size: int = 50,
    from_offset: int = 0,
) -> dict[str, Any]:
    """Build bounded, timeout-limited OpenSearch DSL query filtered by org_id."""
    bounded_size = max(1, min(size, 200))
    bounded_from = max(0, min(from_offset, 10_000))
    must_filters: list[dict[str, Any]] = [{"term": {"org_id": org_id}}]
    if severity:
        must_filters.append({"term": {"severity": severity.upper()[:16]}})
    if source_type:
        must_filters.append({"term": {"source_type": source_type.lower()[:48]}})

    cleaned_q = query_text.strip()[:200]
    must_clauses: list[dict[str, Any]] = []
    if cleaned_q:
        must_clauses.append(
            {
                "simple_query_string": {
                    "query": cleaned_q,
                    "fields": ["summary^2", "event_type", "hostname", "process_name", "ip_address"],
                    "default_operator": "AND",
                    "flags": "AND|OR|PHRASE|PREFIX",
                }
            }
        )
    else:
        must_clauses.append({"match_all": {}})

    return {
        "timeout": "5s",
        "from": bounded_from,
        "size": bounded_size,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": must_clauses, "filter": must_filters}},
    }


def search_events_distributed(
    db: Session,
    *,
    org_id: str,
    query_text: str = "",
    severity: str | None = None,
    source_type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Search events via OpenSearch when available, cleanly falling back to org-scoped RDBMS SQL."""
    settings = get_settings()
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, min(offset, 10_000))
    t0 = time.perf_counter()

    if (settings.opensearch_url or "").strip():
        client, _ = _opensearch_client_and_base()
        if client is not None:
            dsl = build_org_scoped_search_query(
                org_id=org_id,
                query_text=query_text,
                severity=severity,
                source_type=source_type,
                size=bounded_limit,
                from_offset=bounded_offset,
            )
            idx_pattern = (
                f"{settings.opensearch_index_prefix}-{sanitize_index_org_segment(org_id)}-*"
            )
            try:
                with client:
                    resp = client.post(f"/{idx_pattern}/_search", json=dsl)
                    if resp.status_code == 200:
                        data = resp.json()
                        hits = data.get("hits", {}).get("hits", [])
                        total = data.get("hits", {}).get("total", {}).get("value", len(hits))
                        return {
                            "search_backend": "OPENSEARCH",
                            "org_id": org_id,
                            "total": total,
                            "took_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                            "items": [h.get("_source", {}) for h in hits],
                        }
                    if resp.status_code == 404:
                        # No daily index created yet for org -> empty result
                        return {
                            "search_backend": "OPENSEARCH",
                            "org_id": org_id,
                            "total": 0,
                            "took_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                            "items": [],
                        }
            except Exception as exc:
                logger.warning(
                    "opensearch_search_fallback_to_sql",
                    extra={"org_id": org_id, "detail": sanitize_exception_message(exc)},
                )

    # Profile A / fallback org-scoped SQL search
    stmt = select(SecurityEvent).where(SecurityEvent.org_id == org_id)
    count_stmt = select(func.count(SecurityEvent.id)).where(SecurityEvent.org_id == org_id)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.upper())
        count_stmt = count_stmt.where(SecurityEvent.severity == severity.upper())
    if source_type:
        stmt = stmt.where(SecurityEvent.source_type == source_type.lower())
        count_stmt = count_stmt.where(SecurityEvent.source_type == source_type.lower())
    if query_text.strip():
        pat = f"%{query_text.strip()[:120]}%"
        cond = or_(
            SecurityEvent.summary.ilike(pat),
            SecurityEvent.event_type.ilike(pat),
            SecurityEvent.ip_address.ilike(pat),
            SecurityEvent.hostname.ilike(pat),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(db.execute(count_stmt).scalar_one() or 0)
    rows = (
        db.execute(
            stmt.order_by(desc(SecurityEvent.occurred_at)).limit(bounded_limit).offset(bounded_offset)
        )
        .scalars()
        .all()
    )
    return {
        "search_backend": "LOCAL_SQL_FALLBACK",
        "org_id": org_id,
        "total": total,
        "took_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "items": [
            {
                "event_id": r.id,
                "org_id": r.org_id,
                "schema_version": r.schema_version,
                "event_type": r.event_type,
                "category": r.category,
                "severity": r.severity,
                "source_type": r.source_type,
                "source_name": r.source_name,
                "ip_address": r.ip_address,
                "hostname": r.hostname,
                "process_name": r.process_name,
                "ocsf_class_uid": r.ocsf_class_uid,
                "summary": r.summary,
                "@timestamp": r.occurred_at.isoformat(),
            }
            for r in rows
        ],
        "checked_at_utc": utc_now().isoformat(),
    }
