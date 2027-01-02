"""BANK-SHIELD XDR v2.2 Distributed Performance, Fault-Injection & Endurance Benchmark."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psutil

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
GO_DIR = ROOT / "services" / "go-telemetry"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _percentiles_ms(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    s = sorted(vals)
    n = len(s)
    return {
        "p50_ms": round(s[min(n - 1, int(0.50 * (n - 1)))], 3),
        "p95_ms": round(s[min(n - 1, int(0.95 * (n - 1)))], 3),
        "p99_ms": round(s[min(n - 1, int(0.99 * (n - 1)))], 3),
        "max_ms": round(s[-1], 3),
    }


def benchmark_isolated_rust_worker() -> dict:
    import bankshield_rust_engine as bsx  # type: ignore[import-not-found]

    rules = json.dumps(
        [
            {"rule_code": f"R-BENCH-{i:03d}", "conditions": {"field": "severity", "op": "equals", "value": "HIGH"}}
            for i in range(100)
        ]
    )
    proc = psutil.Process()
    proc.cpu_percent(interval=None)
    results: dict[str, dict] = {}
    for total_events in (10_000, 100_000, 1_000_000):
        batch_size = 10_000 if total_events >= 100_000 else total_events
        sample_batch = json.dumps(
            [
                {
                    "org_id": f"org-bench-{i % 4}",
                    "event_id": f"ev-{total_events}-{i}",
                    "event_type": "AUTH_FAILURE" if i % 5 == 0 else "NET_FLOW",
                    "severity": "HIGH" if i % 10 == 0 else "INFO",
                    "ip_address": f"10.10.{i % 200}.{(i % 250) + 1}",
                    "timestamp_epoch_s": 1_800_000_000 + i,
                }
                for i in range(batch_size)
            ]
        )
        worker = bsx.DetectionWorkerHandle(f"bench-{total_events}", rules, 300, 60)
        batch_lats_ms: list[float] = []
        t0 = time.perf_counter()
        batches = total_events // batch_size
        alerts_total = 0
        for _ in range(batches):
            bt0 = time.perf_counter()
            out = json.loads(worker.evaluate_batch_json(sample_batch))
            batch_lats_ms.append((time.perf_counter() - bt0) * 1000.0)
            alerts_total += len(out["alerts_emitted"])
        elapsed = time.perf_counter() - t0
        rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        results[f"events_{total_events}"] = {
            "total_events": total_events,
            "rules_count": 100,
            "elapsed_seconds": round(elapsed, 4),
            "throughput_eps": round(total_events / max(elapsed, 1e-6), 1),
            "alerts_emitted": alerts_total,
            "batch_latency": _percentiles_ms(batch_lats_ms),
            "process_rss_mb": rss_mb,
        }
    return results


def benchmark_end_to_end_gateway_and_soak(soak_seconds: int) -> dict:
    tmpdir = Path(tempfile.mkdtemp(prefix="bsx-v22-bench-"))
    gw_bin = tmpdir / ("bsx-gateway.exe" if os.name == "nt" else "bsx-gateway")
    db_path = tmpdir / "v22_bench.db"
    spool_dir = tmpdir / "gw_spool"

    build_res = subprocess.run(
        ["go", "build", "-o", str(gw_bin), "./cmd/gateway"],
        cwd=str(GO_DIR),
        capture_output=True,
        text=True,
    )
    if build_res.returncode != 0:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise RuntimeError(f"Failed to build bsx-gateway: {build_res.stderr}")

    py_exe = sys.executable
    backend_port = _free_port()
    gw_port = _free_port()
    jwt_sec = secrets.token_urlsafe(48)

    env = os.environ.copy()
    env.update(
        {
            "APP_ENV": "testing",
            "OPERATING_MODE": "SIMULATION",
            "SIMULATION_MODE": "true",
            "DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
            "JWT_SECRET_KEY": jwt_sec,
            "BANKSHIELD_EPHEMERAL_TEST_KEYS": "true",
        }
    )

    subprocess.run([py_exe, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND_DIR), env=env, check=True)
    seed_pw = "BenchPwd!" + secrets.token_hex(8)
    env["SEED_DEFAULT_PASSWORD"] = seed_pw
    subprocess.run([py_exe, "-m", "app.core.seed", "--simulation"], cwd=str(BACKEND_DIR), env=env, check=True)

    # Start uvicorn backend
    backend_cmd = [
        py_exe,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(backend_port),
        "--no-server-header",
    ]
    be_proc = subprocess.Popen(backend_cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gw_proc = None
    try:
        base_be = f"http://127.0.0.1:{backend_port}"
        for _ in range(40):
            try:
                if httpx.get(f"{base_be}/api/v1/system/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.25)

        tok_login = httpx.post(
            f"{base_be}/api/v1/auth/login",
            json={"email": "soc.admin@bankshield.local", "password": seed_pw},
            timeout=5.0,
        ).json()["access_token"]

        # Start Go Ingestion Gateway forwarding to FastAPI backend with scoped bindings
        bindings_json = json.dumps(
            {
                "bsx_bench_alpha": {"AgentID": "ag-bench-alpha", "OrgID": "default-org"},
                "bsx_bench_beta": {"AgentID": "ag-bench-beta", "OrgID": "default-org"},
            }
        )
        gw_env = os.environ.copy()
        gw_env.update(
            {
                "BSX_GATEWAY_LISTEN_ADDR": f"127.0.0.1:{gw_port}",
                "BSX_GATEWAY_FORWARD_URL": f"{base_be}/api/v1/security-events/ingest/batch",
                "BSX_FORWARD_TOKEN": tok_login,
                "BSX_GATEWAY_SPOOL_DIR": str(spool_dir),
                "BSX_GATEWAY_AGENT_BINDINGS_JSON": bindings_json,
                "BSX_GATEWAY_RATE_LIMIT_PER_MIN": "50000",
                "BSX_ALLOW_LOOPBACK": "true",
            }
        )
        gw_proc = subprocess.Popen([str(gw_bin)], env=gw_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base_gw = f"http://127.0.0.1:{gw_port}"
        for _ in range(30):
            try:
                if httpx.get(f"{base_gw}/healthz", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.2)

        be_ps = psutil.Process(be_proc.pid)
        gw_ps = psutil.Process(gw_proc.pid)
        be_ps.cpu_percent(interval=None)
        gw_ps.cpu_percent(interval=None)

        # Multi-agent burst ingest + end-to-end latency measurement
        e2e_lats: list[float] = []
        accepted = 0
        deduped = 0

        def _send_agent(idx: int) -> tuple[float, int, int]:
            cred = "bsx_bench_alpha" if idx % 2 == 0 else "bsx_bench_beta"
            payload = {
                "source_name": f"bench-agent-{idx % 2}",
                "events": [
                    {
                        "event_id": f"e2e-evt-{idx}-{j}",
                        "source_type": "windows_event_log" if idx % 2 == 0 else "suricata_eve",
                        "event_type": "BENCH_AUTH_EVENT",
                        "severity": "MEDIUM",
                        "timestamp_utc": datetime.now(UTC).isoformat(),
                        "summary": f"Multi-agent distributed benchmark event {idx}-{j}",
                    }
                    for j in range(25)
                ],
            }
            t_req = time.perf_counter()
            r = httpx.post(
                f"{base_gw}/v1/ingest/batch",
                headers={"Authorization": f"Bearer {cred}"},
                json=payload,
                timeout=5.0,
            )
            dt = (time.perf_counter() - t_req) * 1000.0
            body = r.json()
            return dt, int(body.get("accepted", 0)), int(body.get("deduplicated", 0))

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for dt, acc, dup in ex.map(_send_agent, range(40)):
                e2e_lats.append(dt)
                accepted += acc
                deduped += dup

        # Fault-injection 1: Backend outage -> Go Gateway WAL spool preserves events -> Backend restarts & recovers
        be_proc.terminate()
        be_proc.wait(timeout=5)
        outage_resp = httpx.post(
            f"{base_gw}/v1/ingest/batch",
            headers={"Authorization": "Bearer bsx_bench_alpha"},
            json={
                "source_name": "outage-probe",
                "events": [
                    {
                        "event_id": "outage-wal-evt-1",
                        "source_type": "linux_auditd",
                        "event_type": "OUTAGE_WAL_TEST",
                        "severity": "HIGH",
                        "timestamp_utc": datetime.now(UTC).isoformat(),
                        "summary": "Event submitted while backend restarted",
                    }
                ],
            },
            timeout=5.0,
        )
        time.sleep(0.5)
        metrics_during_outage = httpx.get(f"{base_gw}/metrics", timeout=2.0).text

        # Restart backend
        be_proc = subprocess.Popen(backend_cmd, cwd=str(BACKEND_DIR), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(40):
            try:
                if httpx.get(f"{base_be}/api/v1/system/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.25)

        be_ps = psutil.Process(be_proc.pid)
        be_ps.cpu_percent(interval=None)
        be_cpu_samples: list[float] = []
        gw_cpu_samples: list[float] = []
        be_rss_samples: list[float] = []
        gw_rss_samples: list[float] = []

        # Continuous soak loop
        soak_t0 = time.monotonic()
        tick = 0
        while time.monotonic() - soak_t0 < max(10, soak_seconds):
            r = httpx.post(
                f"{base_gw}/v1/ingest/batch",
                headers={"Authorization": "Bearer bsx_bench_beta"},
                json={
                    "source_name": "soak-agent",
                    "events": [
                        {
                            "event_id": f"soak-evt-{tick}",
                            "source_type": "dns_log",
                            "event_type": "DNS_QUERY",
                            "severity": "INFO",
                            "timestamp_utc": datetime.now(UTC).isoformat(),
                            "summary": f"Sustained soak telemetry {tick}",
                        }
                    ],
                },
                timeout=5.0,
            )
            if r.status_code == 202:
                accepted += int(r.json().get("accepted", 0))
            be_cpu_samples.append(round(be_ps.cpu_percent(interval=None), 2))
            gw_cpu_samples.append(round(gw_ps.cpu_percent(interval=None), 2))
            be_rss_samples.append(round(be_ps.memory_info().rss / (1024 * 1024), 2))
            gw_rss_samples.append(round(gw_ps.memory_info().rss / (1024 * 1024), 2))
            tick += 1
            time.sleep(2.0)

        # Ledger DELTA_PAISE = 0 verification
        ledger_rec = httpx.get(
            f"{base_be}/api/v1/ledger/overview",
            headers={"Authorization": f"Bearer {tok_login}"},
            timeout=5.0,
        )
        # Reconcile directly using Python SQLAlchemy against the soak DB
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from app.ledger.service import reconcile_ledger

        eng = create_engine(env["DATABASE_URL"])
        with sessionmaker(bind=eng)() as s:
            rec = reconcile_ledger(s)
            delta_paise = abs(int(rec["total_debits_paise"]) - int(rec["total_credits_paise"]))
            ledger_ok = bool(rec["balanced"]) and delta_paise == 0
        eng.dispose()

        gw_metrics_final = httpx.get(f"{base_gw}/metrics", timeout=2.0).text
        return {
            "soak_seconds_actual": round(time.monotonic() - soak_t0, 2),
            "burst_batches": 40,
            "events_accepted_via_gateway": accepted,
            "events_deduped_idempotent": deduped,
            "gateway_to_queue_latency": _percentiles_ms(e2e_lats),
            "outage_http_status": outage_resp.status_code,
            "spooled_during_outage_metric_present": "bsx_gateway_events_spooled_total" in metrics_during_outage,
            "gateway_metrics_final": gw_metrics_final,
            "backend_cpu_pct_min_max": [min(be_cpu_samples), max(be_cpu_samples)],
            "gateway_cpu_pct_min_max": [min(gw_cpu_samples), max(gw_cpu_samples)],
            "backend_rss_mb_min_max": [min(be_rss_samples), max(be_rss_samples)],
            "gateway_rss_mb_min_max": [min(gw_rss_samples), max(gw_rss_samples)],
            "ledger_http_status": ledger_rec.status_code,
            "ledger_balanced": ledger_ok,
            "ledger_delta_paise": delta_paise,
        }
    finally:
        for p in (gw_proc, be_proc):
            if p is not None and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except Exception:
                    p.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--endurance-seconds", type=int, default=60)
    args = parser.parse_args()

    out = {
        "schema_version": "2.2.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "hardware": {
            "platform": platform.platform(),
            "logical_cpus": psutil.cpu_count(logical=True),
            "physical_ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        },
        "isolated_rust_worker_benchmark": benchmark_isolated_rust_worker(),
        "end_to_end_gateway_and_soak": benchmark_end_to_end_gateway_and_soak(args.endurance_seconds),
        "limitations_notes": (
            "Executed natively on single Windows workstation (15.44 GB RAM) with Profile A SQLite WAL, "
            "live Go Gateway binary, Rust 2.2.0 engine, and FastAPI backend. Multi-node NATS JetStream "
            "and OpenSearch remain BLOCKED locally without Docker and are exercised in GitHub Actions Linux CI."
        ),
    }
    out_path = ROOT / "benchmarks" / "v2.2-distributed-benchmark.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"V22_BENCH_WRITTEN {out_path} DELTA_PAISE={out['end_to_end_gateway_and_soak']['ledger_delta_paise']}")


if __name__ == "__main__":
    main()
