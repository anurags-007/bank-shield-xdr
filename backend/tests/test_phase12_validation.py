"""Phase 12 Validation: Pure ASGI Middleware, Composite SIEM Cursor, Hunting & Cache Security."""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.cache import rbac_cache
from app.core.database import Base, get_db
from app.core.rbac import get_user_roles_and_permissions
from app.core.seed import seed_rbac_and_users
from app.core.telemetry_buffer import (
    _MAX_BUFFER_SIZE,
    enqueue_api_telemetry,
    flush_telemetry_batch,
    get_telemetry_buffer_stats,
)
from app.correlation.investigations_engine import execute_threat_hunting_search
from app.main import create_app
from app.models.correlation import UnifiedSecuritySignal
from app.models.telemetry import SecurityEvent
from app.siem.rule_engine import run_detection_pipeline
from app.siem.rules_catalog import ensure_default_rules


def _make_db():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    return eng, Sess


def test_pure_asgi_middleware_security_headers_and_body_guard() -> None:
    _, Sess = _make_db()
    with Sess() as s:
        seed_rbac_and_users(s, demo_password="Phase12!Strong#Password")

    app = create_app()

    def _ovr():
        db = Sess()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _ovr
    client = TestClient(app)

    r = client.get("/api/v1/system/health", headers={"X-Correlation-ID": "p12-corr-test"})
    assert r.status_code == 200
    assert r.headers["x-correlation-id"] == "p12-corr-test"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"

    # Oversized Content-Length rejected early at pure ASGI middleware
    big = client.post(
        "/api/v1/auth/login",
        content=b"{}",
        headers={"Content-Length": "999999999", "Content-Type": "application/json"},
    )
    assert big.status_code == 413
    assert big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_siem_composite_cursor_handles_equal_timestamps_and_late_events() -> None:
    _, Sess = _make_db()
    with Sess() as db:
        ensure_default_rules(db)
        same_ts = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        # Insert 12 events sharing identical timestamps across two 5-event batches + tail
        for i in range(12):
            db.add(
                SecurityEvent(
                    id=f"00000000-0000-0000-0000-{i:012d}",
                    schema_version="2.0",
                    event_type="AUTH_LOGIN_FAILED",
                    category="AUTH",
                    severity="MEDIUM",
                    ip_address="10.10.10.99",
                    correlation_id=f"c-{i}",
                    summary=f"Equal-ts batch item {i}",
                    metadata_json="{}",
                    source_type="banking_app",
                    source_name="lab",
                    occurred_at=same_ts,
                    ingestion_timestamp=same_ts,
                )
            )
        db.commit()

        r1 = run_detection_pipeline(db, mode="LIVE", batch_limit=5)
        r2 = run_detection_pipeline(db, mode="LIVE", batch_limit=5)
        r3 = run_detection_pipeline(db, mode="LIVE", batch_limit=5)
        r4 = run_detection_pipeline(db, mode="LIVE", batch_limit=5)
        assert r1["events_evaluated"] == 5
        assert r2["events_evaluated"] == 5
        assert r3["events_evaluated"] == 2
        assert r4["events_evaluated"] == 0

        # Now insert a LATE event whose occurred_at is 2 hours BEFORE same_ts, but ingested AFTER
        db.add(
            SecurityEvent(
                id="00000000-0000-0000-0000-999999999999",
                schema_version="2.0",
                event_type="AUTH_LOGIN_FAILED",
                category="AUTH",
                severity="HIGH",
                ip_address="10.10.10.99",
                correlation_id="c-late",
                summary="Late out-of-order security event",
                metadata_json="{}",
                source_type="banking_app",
                source_name="lab",
                occurred_at=same_ts - timedelta(hours=2),
                ingestion_timestamp=same_ts + timedelta(seconds=5),
            )
        )
        db.commit()
        r_late = run_detection_pipeline(db, mode="LIVE", batch_limit=5)
        assert r_late["events_evaluated"] == 1


def test_restricted_threat_hunting_grammar_and_validation() -> None:
    _, Sess = _make_db()
    with Sess() as db:
        now = datetime.now(UTC)
        db.add(
            UnifiedSecuritySignal(
                signal_code="SIG-P12-001",
                source_module="FRAUD",
                signal_category="HIGH_VALUE_ANOMALY",
                severity="CRITICAL",
                source_risk_score=91.5,
                confidence=0.92,
                customer_id="CUST-HUNT-01",
                root_event_id="EVT-HUNT-1",
                correlation_id="corr-hunt-1",
                dedup_fingerprint="fp-p12-001",
                occurred_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        db.add(
            UnifiedSecuritySignal(
                signal_code="SIG-P12-002",
                source_module="SIEM",
                signal_category="LOW_NOISE",
                severity="LOW",
                source_risk_score=15.0,
                confidence=0.5,
                customer_id="CUST-HUNT-02",
                root_event_id="EVT-HUNT-2",
                correlation_id="corr-hunt-2",
                dedup_fingerprint="fp-p12-002",
                occurred_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        db.commit()

        res = execute_threat_hunting_search(
            db,
            structured_query="severity=CRITICAL AND risk>=85",
            limit=20,
        )
        assert res["total_matched"] == 1
        assert res["signals_matched"][0]["signal_code"] == "SIG-P12-001"
        assert res["query_time_ms"] >= 0.0
        assert len(res["histogram_buckets"]) >= 1
        assert res["field_stats"]["by_severity"][0]["label"] == "CRITICAL"

        # Unsafe tokens or unknown fields must fail validation cleanly
        for bad_q in [
            "severity=HIGH; DROP TABLE users;--",
            "unknown_col=FOO",
            "eval(os.system('id'))",
        ]:
            try:
                execute_threat_hunting_search(db, structured_query=bad_q)
                raise AssertionError(f"Expected ValueError for unsafe hunt query: {bad_q}")
            except ValueError:
                pass


def test_rbac_cache_invalidation_on_lock_and_telemetry_overflow() -> None:
    _, Sess = _make_db()
    with Sess() as db:
        seed_rbac_and_users(db, demo_password="Phase12!Strong#Password")
        from app.core.rbac import invalidate_rbac_cache
        from app.models.iam import User

        admin = db.execute(
            select(User).where(User.email == "soc.admin@bankshield.local")
        ).scalar_one()
        roles, _ = get_user_roles_and_permissions(db, admin.id)
        assert "super_admin" in roles
        assert rbac_cache.get(f"user:{admin.id}") is not None
        invalidate_rbac_cache(admin.id)
        assert rbac_cache.get(f"user:{admin.id}") is None

        # Overflow telemetry queue cleanly without losing mandatory DB commit paths
        for i in range(_MAX_BUFFER_SIZE + 10):
            enqueue_api_telemetry(
                method="GET",
                path="/api/v1/accounts",
                status_code=200,
                duration_ms=1.2,
                response_bytes=120,
                client_ip="127.0.0.1",
                actor_ref="soc.admin@bankshield.local",
                user_agent="pytest",
                correlation_id=f"c-{i}",
            )
        stats = get_telemetry_buffer_stats()
        assert stats["dropped_overflow"] >= 10
        assert stats["queued_items"] == _MAX_BUFFER_SIZE
        # Drain queue cleanly after assertion
        while flush_telemetry_batch(db, max_items=1024) > 0:
            pass
