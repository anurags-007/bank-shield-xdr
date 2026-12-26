"""Phase 11 SIEM 10k/100k, Real Locust HTTP Load & 10-Minute Sustained Soak Suite."""

import argparse
import ctypes
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "phase11-extended-signing-key-at-least-32-chars")

import uvicorn  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, event, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import QueuePool  # noqa: E402

from app.banking.synthetic_generator import generate_synthetic_dataset  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.fraud.model_lifecycle import train_and_evaluate_suite  # noqa: E402
from app.graph.network_ml import evaluate_graph_ml_experiment  # noqa: E402
from app.ledger.service import reconcile_ledger  # noqa: E402
from app.siem.ingestion import ingest_events_batch  # noqa: E402
from app.siem.rule_engine import run_detection_pipeline  # noqa: E402

BENCH_PW = "Phase11Ext!Synthetic#2026"


def _get_rss_mb() -> float:
    if os.name == "nt":
        class _PMC(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(handle), ctypes.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024.0 * 1024.0)
        return 0.0
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wilson_ci(k: int, n: int, z: float = 1.96) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    denom = 1 + (z * z) / n
    center = (p + (z * z) / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + (z * z) / (4 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def run_siem_scale(Sess, count: int) -> dict:
    rss_before = _get_rss_mb()
    t0 = time.perf_counter()
    with Sess() as s:
        batch_sz = 2000
        for start in range(0, count, batch_sz):
            n_chunk = min(batch_sz, count - start)
            raw = [
                {
                    "source_type": "banking_app" if i % 3 else "auth_log",
                    "event_category": "AUTH" if i % 3 == 0 else "TRANSACTION",
                    "event_action": "AUTH_LOGIN_FAILED" if i % 20 == 0 else "TXN_SUBMITTED",
                    "event_outcome": "FAILURE" if i % 20 == 0 else "SUCCESS",
                    "severity": "MEDIUM" if i % 20 == 0 else "INFO",
                    "ip_address": f"198.51.100.{(i % 200) + 1}",
                    "event_id": f"siem-scale-{count}-{start + i}",
                }
                for i in range(n_chunk)
            ]
            ingest_events_batch(s, raw_events=raw, source_name=f"scale-{count}")
        s.commit()
    ingest_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    alerts_total = 0
    with Sess() as s:
        for _ in range(max(1, count // 2000)):
            res = run_detection_pipeline(s, batch_limit=2000, mode="LIVE")
            alerts_total += int(res.get("alerts_created", 0))
    detect_s = time.perf_counter() - t1
    rss_after = _get_rss_mb()
    return {
        "events_count": count,
        "ingest_seconds": round(ingest_s, 3),
        "ingest_eps": round(count / max(0.001, ingest_s), 2),
        "detect_seconds": round(detect_s, 3),
        "detect_eps": round(count / max(0.001, detect_s), 2),
        "alerts_created": alerts_total,
        "rss_delta_mb": round(rss_after - rss_before, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--soak-seconds", type=int, default=600)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tp = Path(td)
        db_file = tp / "p11_extended.db"
        eng = create_engine(
            f"sqlite:///{db_file}",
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
            generate_synthetic_dataset(s, profile_name="micro", seed=20261242)
            ml_eval = train_and_evaluate_suite(
                s, profile="small", seed=20261242, fraud_prevalence=0.01
            )
            s.commit()

        # 1. SIEM 10k and 100k benchmarks
        siem_10k = run_siem_scale(Sess, 10_000)
        siem_100k = run_siem_scale(Sess, 100_000)

        # 2. Independent unseen-community Graph & ML CIs
        graph_shadow = evaluate_graph_ml_experiment(profile="small", seed=20261245)
        ml_ci_summary = []
        for m in ml_eval.get("models", []):
            cm = m["test_metrics"].get("confusion_matrix", {})
            tp_c, fp_c, fn_c = int(cm.get("tp", 0)), int(cm.get("fp", 0)), int(cm.get("fn", 0))
            ml_ci_summary.append(
                {
                    "model": m["model_name"],
                    "precision": m["test_metrics"]["precision"],
                    "precision_ci95": _wilson_ci(tp_c, tp_c + fp_c),
                    "recall": m["test_metrics"]["recall"],
                    "recall_ci95": _wilson_ci(tp_c, tp_c + fn_c),
                    "pr_auc": m["test_metrics"]["pr_auc"],
                    "brier_score": m["test_metrics"].get("brier_score"),
                    "inference_p95_ms": m["test_metrics"]["inference_p95_ms"],
                }
            )

        # 3. Live TCP Uvicorn Server + Locust Headless Load Tests (5, 15, 30, 50 users)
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

        locust_results = []
        locust_exe = str(ROOT / ".venv" / "Scripts" / "locust.exe")
        locust_file = str(ROOT / "benchmarks" / "locustfile_phase11.py")
        locust_env = dict(os.environ)
        locust_env["LOCUST_BENCH_TOKEN"] = tok

        try:
            for users in (5, 15, 30, 50):
                csv_prefix = str(tp / f"locust_{users}")
                subprocess.run(
                    [
                        locust_exe,
                        "-f",
                        locust_file,
                        "--headless",
                        "-u",
                        str(users),
                        "-r",
                        str(min(users, 15)),
                        "-t",
                        "10s",
                        "--host",
                        f"http://127.0.0.1:{port}",
                        "--csv",
                        csv_prefix,
                        "--only-summary",
                    ],
                    env=locust_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                stats_csv = Path(f"{csv_prefix}_stats.csv")
                agg_row = {}
                if stats_csv.exists():
                    for line in stats_csv.read_text(encoding="utf-8").splitlines():
                        if line.startswith(",Aggregated,") or "Aggregated" in line:
                            cols = line.split(",")
                            agg_row = {
                                "users": users,
                                "requests": int(cols[2]) if len(cols) > 2 else 0,
                                "failures": int(cols[3]) if len(cols) > 3 else 0,
                                "p50_ms": float(cols[4]) if len(cols) > 4 else 0.0,
                                "p95_ms": float(cols[16]) if len(cols) > 16 else 0.0,
                                "p99_ms": float(cols[17]) if len(cols) > 17 else 0.0,
                                "rps": float(cols[9]) if len(cols) > 9 else 0.0,
                            }
                locust_results.append(agg_row or {"users": users, "status": "no_csv"})

            # 4. Sustained Extended Soak Test (default 10 minutes / 600s) over real HTTP + DB checks
            import httpx

            rss_start = _get_rss_mb()
            rss_peak = rss_start
            disk_start = db_file.stat().st_size if db_file.exists() else 0
            soak_reqs = 0
            soak_200 = 0
            soak_429 = 0
            soak_err = 0
            soak_lats: list[float] = []
            t_soak_0 = time.perf_counter()
            hdr = {"Authorization": f"Bearer {tok}"}

            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10.0) as cli:
                while (time.perf_counter() - t_soak_0) < args.soak_seconds:
                    ep = (
                        "/api/v1/system/health"
                        if soak_reqs % 4 == 0
                        else "/api/v1/accounts?limit=20"
                        if soak_reqs % 4 == 1
                        else "/api/v1/alerts?limit=20"
                        if soak_reqs % 4 == 2
                        else "/api/v1/command-center/enterprise-summary"
                    )
                    t_r = time.perf_counter()
                    try:
                        r = cli.get(ep, headers=hdr)
                        soak_lats.append((time.perf_counter() - t_r) * 1000.0)
                        if r.status_code == 200:
                            soak_200 += 1
                        elif r.status_code == 429:
                            soak_429 += 1
                        else:
                            soak_err += 1
                    except Exception:
                        soak_err += 1
                    soak_reqs += 1
                    if soak_reqs % 25 == 0:
                        rss_cur = _get_rss_mb()
                        if rss_cur > rss_peak:
                            rss_peak = rss_cur
                    # Keep ~1.5 RPS steady normal laboratory cadence to respect rate limiting
                    time.sleep(0.55)

            soak_dur = time.perf_counter() - t_soak_0
            rss_end = _get_rss_mb()
            disk_end = db_file.stat().st_size if db_file.exists() else 0
            with Sess() as s:
                rec = reconcile_ledger(s)
                ledger_delta = abs(int(rec["total_debits_paise"]) - int(rec["total_credits_paise"]))
            soak_lats.sort()
            sn = len(soak_lats)
        finally:
            srv.should_exit = True
            th.join(timeout=5)
            eng.dispose()

        out = {
            "siem_scale": {"10k": siem_10k, "100k": siem_100k},
            "fraud_ml_confidence_intervals": ml_ci_summary,
            "graph_shadow_unseen": graph_shadow.get("remediation_summary"),
            "locust_http_tiers": locust_results,
            "extended_soak": {
                "duration_seconds": round(soak_dur, 2),
                "total_requests": soak_reqs,
                "http_200": soak_200,
                "http_429_rate_limited": soak_429,
                "unexpected_errors": soak_err,
                "p50_ms": round(soak_lats[sn // 2], 2) if sn else 0.0,
                "p95_ms": round(soak_lats[min(sn - 1, int(0.95 * sn))], 2) if sn else 0.0,
                "rss_start_mb": round(rss_start, 2),
                "rss_peak_mb": round(rss_peak, 2),
                "rss_end_mb": round(rss_end, 2),
                "rss_growth_mb": round(rss_end - rss_start, 2),
                "db_size_start_bytes": disk_start,
                "db_size_end_bytes": disk_end,
                "ledger_balanced": rec["balanced"],
                "ledger_delta_paise": ledger_delta,
            },
        }
        out_path = ROOT / "benchmarks" / "phase11-soak-results.json"
        out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print("WROTE:", out_path)
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
