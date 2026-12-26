"""Phase 11 Baseline Profiler (cProfile, SQLAlchemy query instrumentation, tracemalloc, EXPLAIN QUERY PLAN, real HTTP vs ASGI)."""

import argparse
import asyncio
import cProfile
import io
import json
import os
import pstats
import socket
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "phase11-profile-signing-key-at-least-32-chars")

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, event, select, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import NullPool, QueuePool  # noqa: E402

from app.banking.synthetic_generator import generate_synthetic_dataset  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.fraud.model_lifecycle import train_and_evaluate_suite  # noqa: E402
from app.fraud.risk_engine import score_transaction_realtime  # noqa: E402
from app.graph.analytics import (  # noqa: E402
    get_bounded_entity_neighborhood,
    run_graph_analytics_job,
)
from app.graph.ingestion import sync_graph_from_banking_and_siem  # noqa: E402
from app.models.banking import BankAccount, Customer, Transaction  # noqa: E402
from app.models.graph import GraphEntity  # noqa: E402
from app.siem.ingestion import ingest_events_batch  # noqa: E402
from app.siem.rule_engine import run_detection_pipeline  # noqa: E402

PROF_PW = "Phase11Profile!Synthetic#2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _attach_sql_probe(eng):
    stats = {"queries": [], "count": 0, "total_ms": 0.0, "writes": 0}

    @event.listens_for(eng, "before_cursor_execute")
    def _before(conn, cursor, statement, parameters, context, executemany):
        conn.info.setdefault("_q_t0", []).append(time.perf_counter())

    @event.listens_for(eng, "after_cursor_execute")
    def _after(conn, cursor, statement, parameters, context, executemany):
        dt_ms = (time.perf_counter() - conn.info["_q_t0"].pop()) * 1000.0
        sql_head = " ".join(statement.strip().split())[:140]
        is_write = any(
            sql_head.upper().startswith(p) for p in ("INSERT", "UPDATE", "DELETE", "COMMIT", "BEGIN IMMEDIATE")
        )
        stats["count"] += 1
        stats["total_ms"] += dt_ms
        if is_write:
            stats["writes"] += 1
        stats["queries"].append({"sql": sql_head, "ms": round(dt_ms, 3), "write": is_write})

    return stats


async def _run_http_load(
    *,
    app=None,
    base_url: str = "http://127.0.0.1",
    token: str,
    tier_name: str,
    concurrency: int,
    requests_per_worker: int,
    mode: str = "asgi",
) -> dict:
    lats: list[float] = []
    errors = 0
    endpoints = [
        "/api/v1/system/health",
        "/api/v1/compliance/overview",
        "/api/v1/command-center/enterprise-summary",
        "/api/v1/accounts",
        "/api/v1/alerts",
    ]

    async def _worker(wid: int) -> None:
        nonlocal errors
        hdrs = {"Authorization": f"Bearer {token}", "X-Forwarded-For": f"10.50.{concurrency}.{wid}"}
        kwargs = {"base_url": base_url, "timeout": 30.0}
        if mode == "asgi":
            kwargs["transport"] = httpx.ASGITransport(
                app=app, client=(f"10.50.{concurrency}.{wid}", 51000 + wid)
            )
        async with httpx.AsyncClient(**kwargs) as cli:
            for r in range(requests_per_worker):
                ep = endpoints[r % len(endpoints)]
                t0 = time.perf_counter()
                try:
                    resp = await cli.get(ep, headers=hdrs)
                    if resp.status_code != 200:
                        errors += 1
                except Exception:
                    errors += 1
                lats.append((time.perf_counter() - t0) * 1000.0)

    t0 = time.perf_counter()
    await asyncio.gather(*[_worker(i) for i in range(concurrency)])
    wall = time.perf_counter() - t0
    lats.sort()
    n = len(lats)
    return {
        "tier": tier_name,
        "mode": mode,
        "concurrency": concurrency,
        "total_requests": n,
        "errors": errors,
        "wall_seconds": round(wall, 3),
        "rps": round(n / max(0.001, wall), 2),
        "p50_ms": round(statistics.median(lats), 2),
        "p95_ms": round(lats[min(n - 1, int(0.95 * n))], 2),
        "p99_ms": round(lats[min(n - 1, int(0.99 * n))], 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="phase11-baseline.json")
    parser.add_argument("--label", default="phase11_baseline_before_optimization")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tp = Path(td)
        db_file = tp / "p11_baseline.db"
        db_url = f"sqlite:///{db_file}"
        use_qpool = "after" in args.label or "optimized" in args.out
        pool_kw = (
            {"poolclass": QueuePool, "pool_size": 30, "max_overflow": 40, "pool_timeout": 30}
            if use_qpool
            else {"poolclass": NullPool}
        )
        eng = create_engine(
            db_url,
            connect_args={"check_same_thread": False, "timeout": 30.0},
            **pool_kw,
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
            seed_rbac_and_users(s, demo_password=PROF_PW)
            generate_synthetic_dataset(s, profile_name="micro", seed=20261240)
            train_and_evaluate_suite(s, profile="micro", seed=20261240, fraud_prevalence=0.02)
            sync_graph_from_banking_and_siem(s, full_rebuild=True)
            s.commit()

        from app.main import create_app

        app = create_app()

        def _ovr():
            db = Sess()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _ovr

        # Attach SQL probe AFTER seeding so profile counts measure request behavior
        sql_stats = _attach_sql_probe(eng)

        with TestClient(app) as tc:
            tok = tc.post(
                "/api/v1/auth/login",
                json={"email": "soc.admin@bankshield.local", "password": PROF_PW},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}"}

            # 1. Per-endpoint SQL Query Count & Timing + cProfile + tracemalloc
            ep_profiles = {}
            tracemalloc.start()
            pr = cProfile.Profile()
            target_eps = [
                ("GET_health", "GET", "/api/v1/system/health"),
                ("GET_compliance_overview", "GET", "/api/v1/compliance/overview"),
                ("GET_enterprise_summary", "GET", "/api/v1/command-center/enterprise-summary"),
                ("GET_banking_accounts", "GET", "/api/v1/accounts?limit=50"),
                ("GET_alerts", "GET", "/api/v1/alerts?limit=50"),
                ("GET_transactions", "GET", "/api/v1/transactions?limit=50"),
            ]
            for label, method, path in target_eps:
                sql_stats["queries"].clear()
                sql_stats["count"] = 0
                sql_stats["total_ms"] = 0.0
                sql_stats["writes"] = 0
                snap1 = tracemalloc.take_snapshot()
                pr.enable()
                t0 = time.perf_counter()
                r = tc.request(method, path, headers=hdr)
                wall_ms = (time.perf_counter() - t0) * 1000.0
                pr.disable()
                snap2 = tracemalloc.take_snapshot()
                diffs = snap2.compare_to(snap1, "lineno")[:5]
                ep_profiles[label] = {
                    "status": r.status_code,
                    "wall_ms": round(wall_ms, 2),
                    "sql_count": sql_stats["count"],
                    "sql_write_count": sql_stats["writes"],
                    "sql_total_ms": round(sql_stats["total_ms"], 2),
                    "top_queries": sorted(sql_stats["queries"], key=lambda x: -x["ms"])[:5],
                    "top_mem_alloc_kb": [
                        {"loc": str(d.traceback[0]), "kb": round(d.size_diff / 1024.0, 2)}
                        for d in diffs
                    ],
                }

            sio = io.StringIO()
            pstats.Stats(pr, stream=sio).sort_stats("cumtime").print_stats(25)
            cprofile_top25 = sio.getvalue()
            tracemalloc.stop()

        # 2. EXPLAIN QUERY PLAN on critical hot SQL queries
        eqp_results = {}
        with Sess() as s:
            sample_cust = s.execute(select(Customer.id).limit(1)).scalar_one_or_none() or "none"
            sample_acct = s.execute(select(BankAccount.id).limit(1)).scalar_one_or_none() or "none"
            plans = {
                "auth_role_perms": (
                    "SELECT roles.name, permissions.code FROM roles "
                    "JOIN user_roles ON user_roles.role_id = roles.id "
                    "JOIN role_permissions ON role_permissions.role_id = roles.id "
                    "JOIN permissions ON permissions.id = role_permissions.permission_id "
                    "WHERE user_roles.user_id = :uid",
                    {"uid": "nonexistent"},
                ),
                "siem_pending_scan": (
                    "SELECT id FROM security_events WHERE occurred_at >= :ts ORDER BY occurred_at ASC LIMIT 200",
                    {"ts": "2020-01-01T00:00:00"},
                ),
                "entity_risk_lookup": (
                    "SELECT id FROM security_entity_profiles WHERE external_id IN (:a, :b) AND latest_risk_score >= 85.0",
                    {"a": sample_cust, "b": sample_acct},
                ),
                "tx_history_account": (
                    "SELECT id FROM transactions WHERE source_account_id = :a ORDER BY created_at DESC LIMIT 50",
                    {"a": sample_acct},
                ),
            }
            for k, (q, params) in plans.items():
                rows = s.execute(text(f"EXPLAIN QUERY PLAN {q}"), params).all()
                eqp_results[k] = [str(tuple(row)) for row in rows]

        # 3. Domain micro-benchmarks: SIEM 500 ingest+detect, Fraud score, Graph sync & mule scan
        with Sess() as s:
            raw_evts = [
                {
                    "source_type": "banking_app",
                    "event_category": "AUTH",
                    "event_action": "AUTH_LOGIN_FAILED" if idx % 5 == 0 else "TXN_SUBMITTED",
                    "event_outcome": "FAILURE" if idx % 5 == 0 else "SUCCESS",
                    "severity": "MEDIUM" if idx % 5 == 0 else "INFO",
                    "ip_address": f"198.51.100.{(idx % 50) + 1}",
                    "event_id": f"p11-prof-{idx}",
                }
                for idx in range(500)
            ]
            t0 = time.perf_counter()
            ingest_events_batch(s, raw_events=raw_evts, source_name="p11-profiler")
            siem_500_ingest_ms = (time.perf_counter() - t0) * 1000.0
            t1 = time.perf_counter()
            proc_res = run_detection_pipeline(s, batch_limit=500, mode="LIVE")
            siem_500_detect_ms = (time.perf_counter() - t1) * 1000.0

            tx = s.execute(select(Transaction).limit(1)).scalar_one()
            t2 = time.perf_counter()
            score_transaction_realtime(s, txn=tx)
            fraud_single_ms = (time.perf_counter() - t2) * 1000.0

            t3 = time.perf_counter()
            run_graph_analytics_job(s, window_hours=720)
            graph_mule_ms = (time.perf_counter() - t3) * 1000.0

            ge_id = s.execute(select(GraphEntity.id).limit(1)).scalar_one_or_none()
            t4 = time.perf_counter()
            if ge_id:
                get_bounded_entity_neighborhood(
                    s, entity_id=ge_id, depth=2, max_nodes=80
                )
            graph_nbr_ms = (time.perf_counter() - t4) * 1000.0
            s.rollback()

        # 4. In-Process ASGI HTTP Load Tiers (5, 15, 30, 50) vs Real Loopback TCP Uvicorn HTTP (15 conc)
        asgi_tiers = [
            asyncio.run(
                _run_http_load(
                    app=app, token=tok, tier_name="ASGI Smoke (5 conc)", concurrency=5, requests_per_worker=10, mode="asgi"
                )
            ),
            asyncio.run(
                _run_http_load(
                    app=app, token=tok, tier_name="ASGI Normal (15 conc)", concurrency=15, requests_per_worker=10, mode="asgi"
                )
            ),
            asyncio.run(
                _run_http_load(
                    app=app, token=tok, tier_name="ASGI Elevated (30 conc)", concurrency=30, requests_per_worker=8, mode="asgi"
                )
            ),
            asyncio.run(
                _run_http_load(
                    app=app, token=tok, tier_name="ASGI Stress (50 conc)", concurrency=50, requests_per_worker=6, mode="asgi"
                )
            ),
        ]

        # Real TCP loopback HTTP server via Uvicorn on ephemeral port
        port = _free_port()
        cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        srv = uvicorn.Server(cfg)
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        try:
            real_http_15 = asyncio.run(
                _run_http_load(
                    base_url=f"http://127.0.0.1:{port}",
                    token=tok,
                    tier_name="Real Loopback TCP HTTP (15 conc)",
                    concurrency=15,
                    requests_per_worker=10,
                    mode="http",
                )
            )
        finally:
            srv.should_exit = True
            th.join(timeout=5)
            eng.dispose()

        out = {
            "phase": args.label,
            "hardware": {
                "os": "Windows 11 Home (10.0.26300)",
                "cpu_logical": os.cpu_count(),
                "ram_gb": 15.43,
                "db_engine": "SQLite 3 WAL + NullPool (file-backed)",
            },
            "endpoint_sql_profiles": ep_profiles,
            "explain_query_plans": eqp_results,
            "domain_timings_ms": {
                "siem_500_ingest_ms": round(siem_500_ingest_ms, 2),
                "siem_500_detect_ms": round(siem_500_detect_ms, 2),
                "siem_events_processed": proc_res.get("events_evaluated"),
                "fraud_single_eval_ms": round(fraud_single_ms, 2),
                "graph_analytics_job_ms": round(graph_mule_ms, 2),
                "graph_neighborhood_ms": round(graph_nbr_ms, 2),
            },
            "asgi_load_tiers": asgi_tiers,
            "real_tcp_http_tier": real_http_15,
            "cprofile_top25_cumtime": cprofile_top25,
        }
        out_path = ROOT / "benchmarks" / args.out
        out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print("WROTE:", out_path)
        for k, v in ep_profiles.items():
            print(f"EP {k}: status={v['status']} wall={v['wall_ms']}ms sql={v['sql_count']} writes={v['sql_write_count']} sql_ms={v['sql_total_ms']}")
        print("ASGI_TIERS:", json.dumps(asgi_tiers))
        print("REAL_HTTP:", json.dumps(real_http_15))


if __name__ == "__main__":
    main()
