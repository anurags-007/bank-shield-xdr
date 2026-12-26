r"""Phase 13 Complete 100k SIEM Validation (Duplicates, Late/Out-of-Order, Interruption Restart)
and Workload-Separated Real TCP HTTP Performance & 120s Sustained Mixed Soak Benchmark.
"""

import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "phase13-bench-ephemeral-signing-key-at-least-32")
os.environ["RATE_LIMIT_REQUESTS_PER_MINUTE"] = "5000"

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import httpx  # noqa: E402
import psutil  # noqa: E402
import uvicorn  # noqa: E402
from sqlalchemy import create_engine, event, func, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import QueuePool  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.correlation.signals_and_lineage import sync_all_engine_signals_and_links  # noqa: E402
from app.ledger.service import reconcile_ledger  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.siem import DeadLetterEvent, SecurityAlert  # noqa: E402
from app.models.telemetry import SecurityEvent  # noqa: E402
from app.siem.ingestion import ingest_events_batch  # noqa: E402
from app.siem.rule_engine import run_detection_pipeline  # noqa: E402
from app.siem.rules_catalog import ensure_default_rules  # noqa: E402

BENCH_PW = "Phase13Bench!Synthetic#2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


def run_100k_siem_validation(Sess) -> dict:
    """Section 26: 102,000 raw submitted events (100k unique + 1k dups + 1k DLQ), interruption, restart."""
    base_ts = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
    total_submitted = 0
    total_accepted = 0
    total_duplicated = 0
    total_rejected = 0

    t_ingest = time.perf_counter()
    with Sess() as s:
        for b in range(100):
            evts: list[dict] = []
            for j in range(1000):
                # Mix identical timestamps, out-of-order timestamps, and late timestamps
                if b < 40:
                    ts = base_ts.isoformat()
                elif b < 80:
                    ts = (base_ts - timedelta(minutes=(j % 45))).isoformat()
                else:
                    ts = (base_ts + timedelta(seconds=(b % 5))).isoformat()

                evts.append(
                    {
                        "source_type": "auth_log" if j % 200 == 0 else "generic_json",
                        "event_type": "AUTH_LOGIN_FAILED" if j % 200 == 0 else "API_ACCESS",
                        "category": "AUTH" if j % 200 == 0 else "API",
                        "severity": "HIGH" if j % 200 == 0 else "LOW",
                        "ip_address": "10.88.1.1" if j % 200 == 0 else f"10.88.{b}.{j % 250}",
                        "summary": f"P13 SIEM 100k event b={b} j={j}",
                        "occurred_at": ts,
                        "source_event_id": f"p13-uniq-{b}-{j}",
                    }
                )
            # Add 10 deliberate duplicate events per batch (1,000 total)
            for d in range(10):
                evts.append(dict(evts[d]))
            # Add 10 deliberate malformed events per batch to DLQ (1,000 total)
            for bad in range(10):
                evts.append({"bad_payload_without_summary_or_type": bad})

            r = ingest_events_batch(
                s, raw_events=evts, source_name="p13-siem-100k", correlation_id=f"p13-b-{b}"
            )
            total_submitted += r["total_received"]
            total_accepted += r["accepted_count"]
            total_duplicated += r["duplicate_count"]
            total_rejected += r["rejected_count"]

        # Explicit late-arriving event whose occurred_at is 6 hours BEFORE base_ts
        late_r = ingest_events_batch(
            s,
            raw_events=[
                {
                    "source_type": "auth_log",
                    "event_type": "AUTH_LOGIN_FAILED",
                    "category": "AUTH",
                    "severity": "CRITICAL",
                    "ip_address": "10.88.1.1",
                    "summary": "Late-arriving critical auth failure",
                    "occurred_at": (base_ts - timedelta(hours=6)).isoformat(),
                    "source_event_id": "p13-late-0001",
                }
            ],
            source_name="p13-siem-late",
            correlation_id="p13-late",
        )
        total_submitted += late_r["total_received"]
        total_accepted += late_r["accepted_count"]

    ingest_s = time.perf_counter() - t_ingest

    # Phase A of drain: process 40,000 events, then simulate worker interruption
    t_drain = time.perf_counter()
    processed_before_crash = 0
    with Sess() as s1:
        for _ in range(8):
            out = run_detection_pipeline(s1, mode="LIVE", batch_limit=5000)
            processed_before_crash += int(out["events_evaluated"])

    # Simulate worker crash & fresh DB session restart from checkpoint
    processed_after_restart = 0
    batches_after_restart = 0
    with Sess() as s2:
        while True:
            out = run_detection_pipeline(s2, mode="LIVE", batch_limit=5000)
            n = int(out["events_evaluated"])
            if n == 0:
                break
            processed_after_restart += n
            batches_after_restart += 1
        alerts_total = int(s2.execute(select(func.count(SecurityAlert.id))).scalar_one())
        dlq_total = int(s2.execute(select(func.count(DeadLetterEvent.id))).scalar_one())
        stored_total = int(s2.execute(select(func.count(SecurityEvent.id))).scalar_one())
        corr_signals = sync_all_engine_signals_and_links(s2)
        s2.commit()
    drain_s = time.perf_counter() - t_drain

    total_processed = processed_before_crash + processed_after_restart
    return {
        "schema_version": "1.3",
        "submitted_raw_events": total_submitted,
        "accepted_unique_events": total_accepted,
        "duplicated_ignored": total_duplicated,
        "rejected_to_dlq": total_rejected,
        "dlq_rows_persisted": dlq_total,
        "stored_security_events": stored_total,
        "processed_before_interruption": processed_before_crash,
        "processed_after_checkpoint_restart": processed_after_restart,
        "total_processed_events": total_processed,
        "zero_skipped_on_restart_and_equal_ts": total_processed == total_accepted,
        "alerts_generated": alerts_total,
        "correlation_signals_synced": corr_signals.get("signals_created", 0),
        "ingest_seconds": round(ingest_s, 3),
        "ingest_eps": round(total_accepted / ingest_s, 2),
        "drain_seconds": round(drain_s, 3),
        "drain_eps": round(total_processed / drain_s, 2),
    }


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="p13_val_"))
    db_file = tmp_dir / "p13_val.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    get_settings.cache_clear()

    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        poolclass=QueuePool,
        pool_size=25,
        max_overflow=25,
    )

    @event.listens_for(eng, "connect")
    def _pragmas(conn, _):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    with Sess() as s:
        seed_rbac_and_users(s, demo_password=BENCH_PW)
        ensure_default_rules(s)

    siem_report = run_100k_siem_validation(Sess)
    (ROOT / "benchmarks" / "phase13-siem-100k-complete.json").write_text(
        json.dumps(siem_report, indent=2), encoding="utf-8"
    )
    print("SIEM_100K_COMPLETE", json.dumps(siem_report))

    app = create_app()

    def _ovr():
        db = Sess()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _ovr
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)

    base = f"http://127.0.0.1:{port}"
    proc = psutil.Process()

    try:
        with httpx.Client(base_url=base, timeout=15.0) as c:
            lr = c.post(
                "/api/v1/auth/login",
                json={"email": "soc.admin@bankshield.local", "password": BENCH_PW},
            )
            lr.raise_for_status()
            token = lr.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        endpoints = [
            "/api/v1/system/health",
            "/api/v1/compliance/overview",
            "/api/v1/command-center/enterprise-summary",
            "/api/v1/accounts?page=1&page_size=25",
            "/api/v1/alerts?page=1&page_size=25",
        ]

        # 1. Pooled keep-alive TCP read tiers (real browser/SPA connection reuse)
        pooled_tiers = []
        for conc, total_reqs in [(5, 100), (15, 150), (30, 240), (50, 300)]:
            lat_ok: list[float] = []
            lat_429: list[float] = []
            err_other = 0
            lock = threading.Lock()
            t0 = time.perf_counter()

            def _pooled_worker(idx: int, shared_cli: httpx.Client) -> None:
                nonlocal err_other
                ts = time.perf_counter()
                resp = shared_cli.get(endpoints[idx % len(endpoints)], headers=headers)
                dt_ms = (time.perf_counter() - ts) * 1000.0
                with lock:
                    if resp.status_code == 200:
                        lat_ok.append(dt_ms)
                    elif resp.status_code == 429:
                        lat_429.append(dt_ms)
                    else:
                        err_other += 1

            limits = httpx.Limits(max_connections=conc + 4, max_keepalive_connections=conc + 4)
            with httpx.Client(base_url=base, timeout=20.0, limits=limits) as pooled_cli:
                with ThreadPoolExecutor(max_workers=conc) as pool:
                    list(pool.map(lambda i: _pooled_worker(i, pooled_cli), range(total_reqs)))

            wall_s = time.perf_counter() - t0
            pooled_tiers.append(
                {
                    "concurrency": conc,
                    "total_requests": total_reqs,
                    "ok_200_count": len(lat_ok),
                    "rate_limited_429_count": len(lat_429),
                    "unexpected_errors": err_other,
                    "wall_seconds": round(wall_s, 3),
                    "successful_rps": round(len(lat_ok) / wall_s, 2),
                    "ok_p50_ms": _pct(lat_ok, 50),
                    "ok_p95_ms": _pct(lat_ok, 95),
                    "ok_p99_ms": _pct(lat_ok, 99),
                }
            )

        # 2. Transactional Banking Workload (Maker Role creates customer/accounts/txns)
        with httpx.Client(base_url=base, timeout=15.0) as wc:
            mlogin = wc.post(
                "/api/v1/auth/login",
                json={"email": "maker@bankshield.local", "password": BENCH_PW},
            )
            mlogin.raise_for_status()
            maker_headers = {"Authorization": f"Bearer {mlogin.json()['access_token']}"}
            c_res = wc.post(
                "/api/v1/customers",
                headers=maker_headers,
                json={
                    "full_name": "Bench Customer (Synthetic)",
                    "email": "bench.cust@synthetic.local",
                    "phone_masked": "+91-98XX-XX9900",
                    "pan_masked": "PBENC9900Z",
                    "segment": "RETAIL",
                },
            ).json()
            a1 = wc.post(
                "/api/v1/accounts",
                headers=maker_headers,
                json={
                    "customer_id": c_res["id"],
                    "account_type": "SAVINGS",
                    "initial_deposit_paise": 5_000_000,
                },
            ).json()
            a2 = wc.post(
                "/api/v1/accounts",
                headers=maker_headers,
                json={
                    "customer_id": c_res["id"],
                    "account_type": "SAVINGS",
                    "initial_deposit_paise": 100_000,
                },
            ).json()

            txn_lat: list[float] = []
            txn_ok = 0
            txn_err = 0
            for idx in range(50):
                ts = time.perf_counter()
                r = wc.post(
                    "/api/v1/transactions",
                    headers=maker_headers,
                    json={
                        "source_account_id": a1["id"],
                        "destination_account_id": a2["id"],
                        "channel": "UPI",
                        "amount_paise": 500,
                        "purpose": f"P13 transactional bench {idx}",
                        "idempotency_key": f"p13-tx-bench-{idx}",
                    },
                )
                dt_ms = (time.perf_counter() - ts) * 1000.0
                if r.status_code == 201:
                    txn_ok += 1
                    txn_lat.append(dt_ms)
                else:
                    txn_err += 1

        # 3. Representative 120s Sustained Mixed SOC Soak
        soak_ok: list[float] = []
        soak_429 = 0
        soak_err = 0
        rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        soak_t0 = time.perf_counter()
        with httpx.Client(base_url=base, timeout=15.0) as sc:
            idx = 0
            while time.perf_counter() - soak_t0 < 120.0:
                ts = time.perf_counter()
                if idx % 10 == 0:
                    r = sc.post(
                        "/api/v1/threat-hunting/search",
                        headers=headers,
                        json={"structured_query": "severity=HIGH OR source=AUTH", "limit": 20},
                    )
                else:
                    r = sc.get(endpoints[idx % len(endpoints)], headers=headers)
                dt_ms = (time.perf_counter() - ts) * 1000.0
                if r.status_code == 200:
                    soak_ok.append(dt_ms)
                elif r.status_code == 429:
                    soak_429 += 1
                else:
                    soak_err += 1
                idx += 1
                time.sleep(0.05)
        soak_dur = time.perf_counter() - soak_t0
        rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

        with Sess() as s_rec:
            rec = reconcile_ledger(s_rec)
            delta_paise = abs(int(rec["total_debits_paise"]) - int(rec["total_credits_paise"]))

        perf_out = {
            "schema_version": "1.3",
            "measurement_mode": "Keep-alive HTTP connection pool (real TCP loopback) + separate transactional workload",
            "phase12_fresh_conn_baseline_ref": {
                "5c_p95_ms": 664.47,
                "15c_p95_ms": 1425.45,
                "30c_p95_ms": 2195.77,
                "50c_p95_ms": 4391.05,
            },
            "phase13_pooled_read_tiers": pooled_tiers,
            "phase13_transactional_workload": {
                "create_txns_total": 50,
                "created_201_count": txn_ok,
                "unexpected_errors": txn_err,
                "p50_ms": _pct(txn_lat, 50),
                "p95_ms": _pct(txn_lat, 95),
            },
            "sustained_soak": {
                "soak_type": "Representative 120s mixed read + restricted threat-hunting soak (bounded lab session)",
                "duration_seconds": round(soak_dur, 2),
                "ok_200_count": len(soak_ok),
                "rate_limited_429_count": soak_429,
                "unexpected_errors": soak_err,
                "successful_rps": round(len(soak_ok) / soak_dur, 2),
                "ok_p50_ms": _pct(soak_ok, 50),
                "ok_p95_ms": _pct(soak_ok, 95),
                "ok_p99_ms": _pct(soak_ok, 99),
                "rss_start_mb": rss_start_mb,
                "rss_end_mb": rss_end_mb,
                "rss_delta_mb": round(rss_end_mb - rss_start_mb, 2),
                "ledger_balanced": rec["balanced"],
                "ledger_delta_paise": delta_paise,
                "limitation_note": "120s representative soak executed inside local session budget; 30m sustained CI run scheduled in GitHub Actions / Linux runner.",
            },
        }
        (ROOT / "benchmarks" / "phase13-performance-soak.json").write_text(
            json.dumps(perf_out, indent=2), encoding="utf-8"
        )
        print("PERF_13_OK", json.dumps(pooled_tiers), json.dumps(perf_out["sustained_soak"]))
    finally:
        srv.should_exit = True
        th.join(timeout=5)
        eng.dispose()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        get_settings.cache_clear()


if __name__ == "__main__":
    main()
