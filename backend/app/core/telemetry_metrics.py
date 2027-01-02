"""Prometheus & OpenTelemetry observability instrumentation for BANK-SHIELD XDR v2.2."""

from __future__ import annotations

import threading
from collections import deque
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import Counter, Gauge, Histogram

from app.core.database import engine

EVENTS_ACCEPTED = Counter(
    "bsx_events_accepted_total", "Total security events accepted by backend ingestion", ["org_id"]
)
EVENTS_PROCESSED = Counter(
    "bsx_events_processed_total", "Total security events processed by detection engine", ["org_id"]
)
EVENTS_REJECTED = Counter(
    "bsx_events_rejected_total", "Total security events rejected or dead-lettered", ["reason"]
)
EVENTS_DROPPED = Counter(
    "bsx_events_dropped_total", "Total bounded-buffer/late-arrival events dropped"
)
DETECTION_LATENCY = Histogram(
    "bsx_detection_latency_seconds",
    "Detection batch evaluation latency",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
INDEXING_LATENCY = Histogram(
    "bsx_indexing_latency_seconds",
    "OpenSearch or SQL indexing latency",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)
DB_POOL_CHECKED_OUT = Gauge("bsx_db_pool_checked_out", "Checked-out SQLAlchemy pool connections")
AGENT_ONLINE_GAUGE = Gauge("bsx_agent_online_count", "Active online endpoint agents")
QUEUE_DEPTH_GAUGE = Gauge("bsx_pipeline_queue_depth", "Current telemetry buffer queue depth")

_LAT_LOCK = threading.Lock()
_RECENT_DETECTION_MS: deque[float] = deque(maxlen=500)
_RECENT_INDEX_MS: deque[float] = deque(maxlen=500)
_TRACER_INIT = False


def get_tracer():
    global _TRACER_INIT
    if not _TRACER_INIT:
        provider = TracerProvider(resource=Resource.create({"service.name": "bankshield-xdr"}))
        trace.set_tracer_provider(provider)
        _TRACER_INIT = True
    return trace.get_tracer("bankshield.xdr", "2.2.0")


def record_detection_timing(ms: float) -> None:
    DETECTION_LATENCY.observe(max(0.0, ms) / 1000.0)
    with _LAT_LOCK:
        _RECENT_DETECTION_MS.append(max(0.0, ms))


def record_indexing_timing(ms: float) -> None:
    INDEXING_LATENCY.observe(max(0.0, ms) / 1000.0)
    with _LAT_LOCK:
        _RECENT_INDEX_MS.append(max(0.0, ms))


def _percentiles(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    s = sorted(vals)
    n = len(s)
    return {
        "p50_ms": round(s[min(n - 1, int(0.50 * (n - 1)))], 3),
        "p95_ms": round(s[min(n - 1, int(0.95 * (n - 1)))], 3),
        "p99_ms": round(s[min(n - 1, int(0.99 * (n - 1)))], 3),
    }


def collect_observability_snapshot() -> dict[str, Any]:
    pool_checked_out = 0
    pool_size = 0
    pool = getattr(engine, "pool", None)
    if pool is not None:
        checked_fn = getattr(pool, "checkedout", None)
        size_fn = getattr(pool, "size", None)
        if callable(checked_fn):
            pool_checked_out = int(checked_fn())
        if callable(size_fn):
            pool_size = int(size_fn())
    DB_POOL_CHECKED_OUT.set(pool_checked_out)

    with _LAT_LOCK:
        det_vals = list(_RECENT_DETECTION_MS)
        idx_vals = list(_RECENT_INDEX_MS)

    return {
        "otel_initialized": _TRACER_INIT,
        "db_pool": {
            "checked_out": pool_checked_out,
            "pool_size": pool_size,
        },
        "detection_latency": _percentiles(det_vals),
        "indexing_latency": _percentiles(idx_vals),
    }
