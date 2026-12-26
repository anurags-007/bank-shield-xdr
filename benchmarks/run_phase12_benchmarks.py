"""Phase 12 Real HTTP Performance, Composite SIEM Drain & Representative Soak Benchmark."""

from __future__ import annotations

import json
import os
import shutil
import socket
import statistics
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psutil
import uvicorn
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.ledger.service import reconcile_ledger  # noqa: E402
from app.main import create_app  # noqa: E402
from app.siem.ingestion import ingest_events_batch  # noqa: E402
from app.siem.rule_engine import run_detection_pipeline  # noqa: E402
from app.siem.rules_catalog import ensure_default_rules  # noqa: E402

BENCH_PW = "Phase12Bench!#2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int((p / 100.0) * (len(s) - 1))))
    return round(s[idx], 2)


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="bs_p12_bench_"))
    os.environ["RATE_LIMIT_REQUESTS_PER_MINUTE"] = "20000"
    from app.core.config import get_settings

    get_settings.cache_clear()

    db_path = tmp_dir / "bench_p12.db"
    eng = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        poolclass=QueuePool,
        pool_size=30,
        max_overflow=40,
        pool_timeout=30,
    )

    @event.listens_for(eng, "connect")
    def _pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    with Sess() as s:
        seed_rbac_and_users(s, demo_password=BENCH_PW)
        ensure_default_rules(s)

    # 1. Full 10,000-event SIEM ingest + complete deterministic composite cursor drain
    siem_start = time.perf_counter()
    same_ts = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC).isoformat()
    total_ingested = 0
    with Sess() as s:
        for batch_idx in range(20):
            evts = [
                {
                    "event_type": "AUTH_LOGIN_FAILED" if j % 5 == 0 else "API_ACCESS",
                    "category": "AUTH" if j % 5 == 0 else "API",
                    "severity": "MEDIUM",
                    "ip_address": f"10.20.{batch_idx}.{j % 250}",
                    "summary": f"Phase 12 bench event {batch_idx}-{j}",
                    "occurred_at": same_ts,
                }
                for j in range(500)
            ]
            res = ingest_events_batch(
                s, raw_events=evts, source_name="p12-bench", correlation_id=f"p12-b-{batch_idx}"
            )
            total_ingested += int(res["accepted_count"])
    ingest_s = time.perf_counter() - siem_start

    drain_start = time.perf_counter()
    total_drained = 0
    drain_batches = 0
    with Sess() as s:
        while True:
            out = run_detection_pipeline(s, mode="LIVE", batch_limit=2500)
            n = int(out["events_evaluated"])
            if n == 0:
                break
            total_drained += n
            drain_batches += 1
    drain_s = time.perf_counter() - drain_start

    # 2. Spin up real TCP Uvicorn with pure ASGI middleware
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

        # Tier benchmarks: identical 150-request & scaled 5/15/30/50 concurrency over real TCP sockets
        tcp_tiers = []
        for conc, total_reqs in [(5, 100), (15, 150), (30, 240), (50, 300)]:
            lat_ok: list[float] = []
            lat_429: list[float] = []
            err_other = 0
            lock = threading.Lock()
            t0 = time.perf_counter()

            def _worker(idx: int) -> None:
                nonlocal err_other
                ep = endpoints[idx % len(endpoints)]
                ts = time.perf_counter()
                with httpx.Client(base_url=base, timeout=20.0) as cli:
                    resp = cli.get(ep, headers=headers)
                dt_ms = (time.perf_counter() - ts) * 1000.0
                with lock:
                    if resp.status_code == 200:
                        lat_ok.append(dt_ms)
                    elif resp.status_code == 429:
                        lat_429.append(dt_ms)
                    else:
                        err_other += 1

            with ThreadPoolExecutor(max_workers=conc) as pool:
                list(pool.map(_worker, range(total_reqs)))

            wall_s = time.perf_counter() - t0
            tcp_tiers.append(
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

        # Representative sustained real-HTTP soak (90s mixed workload: reads + hunting + SIEM)
        soak_lat_ok: list[float] = []
        soak_429 = 0
        soak_err = 0
        rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        soak_t0 = time.perf_counter()
        with httpx.Client(base_url=base, timeout=15.0) as sc:
            i = 0
            while time.perf_counter() - soak_t0 < 90.0:
                ts = time.perf_counter()
                if i % 10 == 0:
                    r = sc.post(
                        "/api/v1/threat-hunting/search",
                        headers=headers,
                        json={"structured_query": "severity=HIGH OR source=FRAUD", "limit": 20},
                    )
                else:
                    r = sc.get(endpoints[i % len(endpoints)], headers=headers)
                dt_ms = (time.perf_counter() - ts) * 1000.0
                if r.status_code == 200:
                    soak_lat_ok.append(dt_ms)
                elif r.status_code == 429:
                    soak_429 += 1
                else:
                    soak_err += 1
                i += 1
                time.sleep(0.05)
        soak_dur = time.perf_counter() - soak_t0
        rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

        with Sess() as s:
            rec = reconcile_ledger(s)

        http_out = {
            "schema_version": "1.2",
            "middleware": "CorrelationAndSecurityMiddleware (pure ASGI)",
            "baseline_phase11_tcp_15c": {
                "rps": 21.55,
                "p50_ms": 227.24,
                "p95_ms": 2428.93,
            },
            "phase12_tcp_tiers": tcp_tiers,
            "siem_composite_cursor_10k": {
                "total_ingested_same_timestamp": total_ingested,
                "ingest_seconds": round(ingest_s, 3),
                "ingest_eps": round(total_ingested / ingest_s, 2),
                "total_drained_verified": total_drained,
                "drain_batches": drain_batches,
                "drain_seconds": round(drain_s, 3),
                "drain_eps": round(total_drained / drain_s, 2),
                "zero_skipped_equal_timestamp": total_drained == total_ingested,
            },
        }
        soak_out = {
            "schema_version": "1.2",
            "soak_type": "Representative mixed read + threat-hunt real TCP soak (90s lab budget)",
            "duration_seconds": round(soak_dur, 2),
            "ok_200_count": len(soak_lat_ok),
            "rate_limited_429_count": soak_429,
            "unexpected_errors": soak_err,
            "successful_rps": round(len(soak_lat_ok) / soak_dur, 2),
            "ok_p50_ms": _pct(soak_lat_ok, 50),
            "ok_p95_ms": _pct(soak_lat_ok, 95),
            "ok_p99_ms": _pct(soak_lat_ok, 99),
            "rss_start_mb": rss_start_mb,
            "rss_end_mb": rss_end_mb,
            "rss_delta_mb": round(rss_end_mb - rss_start_mb, 2),
            "ledger_balanced": rec["balanced"],
            "ledger_delta_paise": abs(rec["total_debits_paise"] - rec["total_credits_paise"]),
            "limitation_note": "90s representative soak executed inside Windows session budget; 30m/60m soak pending dedicated Linux CI runner.",
        }

        (ROOT / "benchmarks" / "phase12-http-performance.json").write_text(
            json.dumps(http_out, indent=2), encoding="utf-8"
        )
        (ROOT / "benchmarks" / "phase12-soak-results.json").write_text(
            json.dumps(soak_out, indent=2), encoding="utf-8"
        )
        print("PHASE12_BENCH_OK", json.dumps(http_out["phase12_tcp_tiers"][1]), json.dumps(soak_out))
    finally:
        srv.should_exit = True
        th.join(timeout=5)
        eng.dispose()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        get_settings.cache_clear()


if __name__ == "__main__":
    main()
