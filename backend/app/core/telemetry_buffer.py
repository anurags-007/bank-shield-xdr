"""Non-blocking bounded asynchronous API telemetry writer.

Decouples ApiTelemetry DB inserts from the synchronous HTTP request path so high-concurrency
reads do not serialize on per-request SQLite write commits.
"""

import json
import threading
import time
from collections import deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.security_analytics import ApiInventory, ApiTelemetry
from app.security_analytics.api_security import redact_sensitive_dict

logger = get_logger("bankshield.telemetry_buffer")

_MAX_BUFFER_SIZE = 4096
_HIGH_WATERMARK = int(_MAX_BUFFER_SIZE * 0.90)
_buffer_lock = threading.Lock()
_telemetry_queue: deque[dict[str, Any]] = deque(maxlen=_MAX_BUFFER_SIZE)
_dropped_count = 0
_high_watermark_hits = 0
_flushed_total = 0
_inv_id_cache: dict[tuple[str, str], str] = {}
_inv_cache_ts = 0.0
_worker_started = False
_stop_event = threading.Event()


def enqueue_api_telemetry(
    *,
    method: str,
    path: str,
    status_code: int,
    duration_ms: float,
    response_bytes: int,
    client_ip: str,
    actor_ref: str | None,
    user_agent: str,
    correlation_id: str,
    query_params: dict[str, Any] | None = None,
) -> None:
    """Enqueue redacted API telemetry in O(1) memory without opening a DB transaction."""
    global _dropped_count, _high_watermark_hits
    redacted = redact_sensitive_dict(query_params or {})
    item = {
        "method": method[:12],
        "path": path[:220],
        "status_code": status_code,
        "duration_ms": round(duration_ms, 2),
        "response_bytes": max(0, response_bytes),
        "client_ip": client_ip[:64],
        "actor_ref": actor_ref[:128] if actor_ref else None,
        "user_agent_summary": user_agent[:160],
        "correlation_id": correlation_id[:64],
        "redacted_params_json": json.dumps(redacted, default=str)[:1000],
        "recorded_at": utc_now(),
    }
    warn_watermark = False
    with _buffer_lock:
        qlen = len(_telemetry_queue)
        if qlen >= _MAX_BUFFER_SIZE:
            _dropped_count += 1
        elif qlen >= _HIGH_WATERMARK:
            _high_watermark_hits += 1
            warn_watermark = _high_watermark_hits == 1 or _high_watermark_hits % 100 == 0
        _telemetry_queue.append(item)
    if warn_watermark:
        logger.warning(
            "telemetry_buffer_high_watermark",
            queued=qlen,
            max_size=_MAX_BUFFER_SIZE,
            dropped=_dropped_count,
        )


def flush_telemetry_batch(db: Session, *, max_items: int = 256) -> int:
    """Flush queued telemetry items in one bulk transaction."""
    global _flushed_total, _inv_cache_ts
    batch: list[dict[str, Any]] = []
    with _buffer_lock:
        while _telemetry_queue and len(batch) < max_items:
            batch.append(_telemetry_queue.popleft())
    if not batch:
        return 0

    db.bulk_insert_mappings(ApiTelemetry, batch)

    now_mono = time.monotonic()
    if now_mono - _inv_cache_ts > 60.0 or not _inv_id_cache:
        inv_rows = db.execute(
            select(ApiInventory.id, ApiInventory.method, ApiInventory.path_template)
        ).all()
        _inv_id_cache.clear()
        for iid, m, pt in inv_rows:
            _inv_id_cache[(m, pt)] = iid
        _inv_cache_ts = now_mono

    counts: dict[str, list[int]] = {}
    for row in batch:
        iid = _inv_id_cache.get((row["method"], row["path"][:180]))
        if iid:
            rec = counts.setdefault(iid, [0, 0, 0])
            rec[0] += 1
            st = int(row["status_code"])
            if 400 <= st < 500:
                rec[1] += 1
            elif st >= 500:
                rec[2] += 1
    if counts:
        now = utc_now()
        inv_objs = (
            db.execute(select(ApiInventory).where(ApiInventory.id.in_(list(counts.keys()))))
            .scalars()
            .all()
        )
        for inv in inv_objs:
            tot, e4, e5 = counts[inv.id]
            inv.request_count += tot
            inv.error_4xx_count += e4
            inv.error_5xx_count += e5
            inv.last_seen_at = now

    db.commit()
    with _buffer_lock:
        _flushed_total += len(batch)
    return len(batch)


def ensure_telemetry_worker(session_factory) -> None:
    """Start lightweight background telemetry flusher once per process."""
    global _worker_started
    if _worker_started:
        return
    _worker_started = True
    _stop_event.clear()

    def _loop() -> None:
        while not _stop_event.wait(0.75):
            try:
                with _buffer_lock:
                    pending = len(_telemetry_queue)
                if pending == 0:
                    continue
                with session_factory() as db:
                    flush_telemetry_batch(db, max_items=512)
            except Exception as exc:
                logger.debug("telemetry_flush_skipped", error=sanitize_exception_message(exc))

    th = threading.Thread(target=_loop, name="bankshield-telemetry-flusher", daemon=True)
    th.start()


def get_telemetry_buffer_stats() -> dict[str, Any]:
    with _buffer_lock:
        qlen = len(_telemetry_queue)
        return {
            "queued_items": qlen,
            "max_buffer_size": _MAX_BUFFER_SIZE,
            "buffer_utilization_pct": round((qlen / _MAX_BUFFER_SIZE) * 100.0, 2),
            "high_watermark_hits": _high_watermark_hits,
            "flushed_total": _flushed_total,
            "dropped_overflow": _dropped_count,
            "worker_started": _worker_started,
        }
