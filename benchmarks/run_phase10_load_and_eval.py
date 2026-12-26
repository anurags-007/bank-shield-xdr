"""Phase 10 Multi-Prevalence ML Evaluation, Graph Low-Prevalence Check & Live HTTP Load Runner."""

import asyncio
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "bench-ephemeral-signing-key-at-least-32-chars-long")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.fraud.model_lifecycle import train_and_evaluate_suite  # noqa: E402
from app.graph.network_ml import evaluate_graph_ml_experiment  # noqa: E402
from app.models.siem import DetectionRule  # noqa: E402
from app.siem.rule_engine import evaluate_condition  # noqa: E402

BENCH_PW = "BenchSynthetic!Password#2026"


def _extract_positive_sample(cond: dict, base: dict) -> dict:
    """Synthesize a clean positive event dict matching structured rule leaf predicates."""
    out = dict(base)
    for k, v in cond.items():
        if k in {"all", "all_of"} and isinstance(v, list):
            for sub in v:
                out = _extract_positive_sample(sub, out)
        elif k in {"any", "any_of"} and isinstance(v, list) and v:
            out = _extract_positive_sample(v[0], out)
        elif k in {"not", "not_any"}:
            continue
    if "field" in cond and "op" in cond:
        f = cond["field"]
        op = cond["op"]
        val = cond.get("value")
        parts = f.split(".")
        target = out
        for p in parts[:-1]:
            if p not in target or not isinstance(target[p], dict):
                target[p] = {}
            target = target[p]
        leaf = parts[-1]
        if op in {"eq", "equals", "in"}:
            target[leaf] = val[0] if isinstance(val, list) and val else val
        elif op in {"gte", "gt"}:
            target[leaf] = (float(val) + 1) if isinstance(val, (int, float)) else val
        elif op in {"lte", "lt"}:
            target[leaf] = (float(val) - 1) if isinstance(val, (int, float)) else val
        elif op in {"contains", "startswith", "endswith"}:
            target[leaf] = str(val)
        elif op == "regex":
            # Synthesize string matching common prefix/token regex patterns
            target[leaf] = str(val).replace("^", "").replace("$", "").replace(".*", "TEST").split("|")[0]
        elif op == "exists":
            target[leaf] = True
        elif op in {"neq", "not_equals"}:
            target[leaf] = "NON_MATCH_OTHER_VALUE"
    return out


async def _run_http_load_tier(
    app,
    token: str,
    tier_name: str,
    concurrency: int,
    requests_per_worker: int,
    *,
    distinct_client_ips: bool = True,
) -> dict:
    latencies_ms: list[float] = []
    errors = 0
    rate_limited_429 = 0

    async def _worker(wid: int) -> None:
        nonlocal errors, rate_limited_429
        client_tuple = (
            (f"10.20.{concurrency}.{wid}", 50000 + wid)
            if distinct_client_ips
            else ("10.99.99.99", 50001)
        )
        worker_transport = httpx.ASGITransport(app=app, client=client_tuple)
        hdrs = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(transport=worker_transport, base_url="http://bench.local") as cli:
            for r in range(requests_per_worker):
                t0 = time.perf_counter()
                ep = (
                    "/api/v1/system/health"
                    if r % 3 == 0
                    else "/api/v1/compliance/overview"
                    if r % 3 == 1
                    else "/api/v1/command-center/enterprise-summary"
                )
                resp = await cli.get(ep, headers=hdrs)
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                if resp.status_code == 429:
                    rate_limited_429 += 1
                    errors += 1
                elif resp.status_code != 200:
                    errors += 1

    t_start = time.perf_counter()
    await asyncio.gather(*[_worker(i) for i in range(concurrency)])
    wall_s = time.perf_counter() - t_start
    lats = sorted(latencies_ms)
    n = len(lats)
    return {
        "tier": tier_name,
        "concurrency": concurrency,
        "total_requests": n,
        "errors": errors,
        "rate_limited_429": rate_limited_429,
        "error_rate_pct": round(100.0 * errors / max(1, n), 3),
        "wall_seconds": round(wall_s, 3),
        "rps": round(n / max(0.001, wall_s), 2),
        "p50_ms": round(statistics.median(lats), 2),
        "p95_ms": round(lats[min(n - 1, int(0.95 * n))], 2),
        "p99_ms": round(lats[min(n - 1, int(0.99 * n))], 2),
    }


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tp = Path(td)
        db_file = tp / "phase10_bench.db"
        eng = create_engine(
            f"sqlite:///{db_file}",
            connect_args={"check_same_thread": False, "timeout": 30.0},
            poolclass=NullPool,
        )
        Base.metadata.create_all(bind=eng)
        Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False)
        with Sess() as s:
            seed_rbac_and_users(s, demo_password=BENCH_PW)

        # 1. Multi-prevalence ML evaluation (0.1%, 0.5%, 1%, 2%)
        ml_results = []
        for prev in (0.001, 0.005, 0.01, 0.02):
            with Sess() as s:
                res = train_and_evaluate_suite(
                    s, profile="small", seed=20261231, fraud_prevalence=prev
                )
                s.commit()
                ml_results.append(
                    {
                        "prevalence": prev,
                        "selected_model": res.get("recommended_default"),
                        "models": res.get("models"),
                    }
                )

        # 2. Graph low-prevalence independent unseen-community check (shadow mode)
        graph_evals = {
            "seed_20261230": evaluate_graph_ml_experiment(profile="small", seed=20261230),
            "seed_20261231": evaluate_graph_ml_experiment(profile="small", seed=20261231),
        }

        # 3. Validate all 84 SIEM detection rules
        with Sess() as s:
            rules = (
                s.execute(select(DetectionRule).where(DetectionRule.is_enabled.is_(True)))
                .scalars()
                .all()
            )
            neg_base = {
                "event_action": "BENIGN_HEARTBEAT",
                "event_category": "SYSTEM",
                "event_outcome": "SUCCESS",
                "severity": "INFO",
                "source_type": "APPLICATION",
                "http_status": 200,
                "amount_paise": 50,
            }
            rule_checks = []
            for r in rules:
                cond = json.loads(r.conditions_json)
                neg_hit = evaluate_condition(neg_base, cond)
                pos_ev = _extract_positive_sample(cond, neg_base)
                pos_hit = evaluate_condition(pos_ev, cond)
                rule_checks.append(
                    {
                        "rule_code": r.rule_code,
                        "severity": r.severity,
                        "negative_match": neg_hit,
                        "positive_match": pos_hit,
                    }
                )

        # 4. Concurrent HTTP API load tests (Smoke=5, Normal=15, Elevated=30, Stress=50)
        from app.main import create_app

        app = create_app()

        def _ovr():
            db = Sess()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _ovr
        with TestClient(app) as tc:
            tok = tc.post(
                "/api/v1/auth/login",
                json={"email": "soc.admin@bankshield.local", "password": BENCH_PW},
            ).json()["access_token"]

        try:
            load_tiers = [
                asyncio.run(
                    _run_http_load_tier(
                        app, tok, "Smoke (5 conc, distinct IP)", 5, 10, distinct_client_ips=True
                    )
                ),
                asyncio.run(
                    _run_http_load_tier(
                        app, tok, "Normal Lab (15 conc, distinct IP)", 15, 15, distinct_client_ips=True
                    )
                ),
                asyncio.run(
                    _run_http_load_tier(
                        app, tok, "Elevated Lab (30 conc, distinct IP)", 30, 15, distinct_client_ips=True
                    )
                ),
                asyncio.run(
                    _run_http_load_tier(
                        app, tok, "Stress Lab (50 conc, distinct IP)", 50, 15, distinct_client_ips=True
                    )
                ),
                asyncio.run(
                    _run_http_load_tier(
                        app, tok, "DoS Rate-Limit Check (Single IP Burst)", 15, 15, distinct_client_ips=False
                    )
                ),
            ]
        finally:
            eng.dispose()

        report = {
            "environment": "Windows 11 CPU-only, SQLite Profile A",
            "ml_multi_prevalence": ml_results,
            "graph_shadow_evaluations": {
                k: v.get("results") or v.get("metrics") or v for k, v in graph_evals.items()
            },
            "siem_rules_summary": {
                "total_enabled": len(rule_checks),
                "negative_false_hits": sum(1 for c in rule_checks if c["negative_match"]),
                "positive_synthesized_hits": sum(1 for c in rule_checks if c["positive_match"]),
            },
            "http_load_tiers": load_tiers,
        }
        out_path = ROOT / "benchmarks" / "phase10_validation_metrics.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("WROTE:", out_path)
        print(json.dumps(report["siem_rules_summary"]))
        print("LOAD_TIERS:", json.dumps(load_tiers))


if __name__ == "__main__":
    main()
