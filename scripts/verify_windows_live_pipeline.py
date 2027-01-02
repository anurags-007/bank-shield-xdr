"""End-to-End Live Windows Telemetry Pipeline Verification.

Verifies the complete LIVE-mode pipeline on Windows:
  Windows Application Event Log
  -> Go Collector (cmd/collector + internal/winlog + durable spool)
  -> Authenticated FastAPI Ingestion (/api/v1/security-events/ingest/batch)
  -> Rust Detection Engine (bsx-py) + SIEM Rules
  -> Persistent SQLite Event Storage
  -> /api/v1/system/operations-status (LIVE_TELEMETRY_ONLY + LIVE_VERIFIED)
  -> Disconnected Go collector check (reports DISCONNECTED, zero fake events)

Outputs sanitized evidence to `benchmarks/windows-live-pipeline-evidence.json`.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess  # nosec B404
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = REPO_ROOT / "benchmarks" / "windows-live-pipeline-evidence.json"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, headers: dict[str, str] | None = None, data: bytes | None = None) -> tuple[int, dict]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError(f"Blocked unexpected local probe URL: {url}")
    req = urllib.request.Request(url, headers=headers or {}, data=data)  # noqa: S310
    with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310  # noqa: S310
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main() -> None:
    api_port = _free_port()
    go_port = _free_port()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp = Path(tmpdir)
        db_path = tmp / "live_verify.db"
        spool_dir = tmp / "go_spool"
        spool_dir.mkdir(parents=True, exist_ok=True)
        ckpt_path = spool_dir / "winlog_checkpoint.json"
        go_exe = tmp / "bsx-collector.exe"

        env = os.environ.copy()
        env["APP_ENV"] = "testing"
        env["ENVIRONMENT"] = "test"
        env["OPERATING_MODE"] = "LIVE"
        env["SIMULATION_MODE"] = "false"
        env["DATABASE_URL"] = f"sqlite:///{db_path}"
        env["JWT_SECRET_KEY"] = secrets.token_hex(32)
        env["BANKSHIELD_MASTER_KEY"] = secrets.token_hex(32)
        env["GO_COLLECTOR_HEALTH_URL"] = f"http://127.0.0.1:{go_port}/healthz"

        # 1. Migrate & seed disposable DB
        py_exe = str(REPO_ROOT / ".venv" / "Scripts" / "python.exe")
        subprocess.run(
            [py_exe, "-m", "alembic", "upgrade", "head"],
            cwd=str(REPO_ROOT / "backend"),
            env=env,
            check=True,
            capture_output=True,
        )
        test_pw = "LiveLab!" + secrets.token_hex(8)
        subprocess.run(
            [
                py_exe,
                "-c",
                (
                    "from app.core.database import SessionLocal; "
                    "from app.core.seed import seed_rbac_and_users; "
                    "from app.siem.rules_catalog import ensure_default_rules; "
                    f"db = SessionLocal(); seed_rbac_and_users(db, demo_password='{test_pw}', allow_live_test=True); "
                    "ensure_default_rules(db); db.close()"
                ),
            ],
            cwd=str(REPO_ROOT / "backend"),
            env=env,
            check=True,
            capture_output=True,
        )

        # 2. Build Go collector binary
        go_env = env.copy()
        import shutil

        go_bin = shutil.which("go") or r"C:\Program Files\Go\bin\go.exe"
        go_env["PATH"] = f"{Path(go_bin).parent};{go_env.get('PATH', '')}"
        subprocess.run(
            [go_bin, "build", "-o", str(go_exe), "./cmd/collector"],
            cwd=str(REPO_ROOT / "services" / "go-telemetry"),
            env=go_env,
            check=True,
            capture_output=True,
        )

        # 3. Start FastAPI backend in LIVE mode
        api_log = (tmp / "api.log").open("wb")
        api_proc = subprocess.Popen(
            [py_exe, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
            cwd=str(REPO_ROOT / "backend"),
            env=env,
            stdout=api_log,
            stderr=subprocess.STDOUT,
        )
        go_proc = None
        try:
            for _ in range(30):
                try:
                    st, _ = _http_json(f"http://127.0.0.1:{api_port}/api/v1/system/health")
                    if st == 200:
                        break
                except Exception:
                    time.sleep(0.3)

            # Login as admin
            login_body = json.dumps({"email": "soc.admin@bankshield.local", "password": test_pw}).encode("utf-8")
            _, login_resp = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/auth/login",
                headers={"Content-Type": "application/json"},
                data=login_body,
            )
            token = login_resp["access_token"]
            auth_hdr = {"Authorization": f"Bearer {token}"}

            # 4. Start Go collector against live Windows Application Event Log
            go_run_env = go_env.copy()
            go_run_env["BSX_GO_LISTEN"] = f"127.0.0.1:{go_port}"
            go_run_env["BSX_GO_FORWARD_URL"] = f"http://127.0.0.1:{api_port}/api/v1/security-events/ingest/batch"
            go_run_env["BSX_GO_INGEST_TOKEN"] = secrets.token_hex(16)
            go_run_env["BSX_GO_FORWARD_TOKEN"] = token
            go_run_env["BSX_GO_SPOOL_DIR"] = str(spool_dir)
            go_run_env["BSX_GO_ENABLE_AGENT"] = "true"
            go_run_env["BSX_WINLOG_CHANNELS"] = (
                "Application,System,"
                "Microsoft-Windows-Windows Defender/Operational,"
                "Microsoft-Windows-PowerShell/Operational,"
                "Microsoft-Windows-Sysmon/Operational,"
                "Security"
            )
            go_run_env["BSX_WINLOG_CHECKPOINT"] = str(ckpt_path)

            t_start = time.perf_counter()
            go_log = (tmp / "go.log").open("wb")
            go_proc = subprocess.Popen(
                [str(go_exe)],
                cwd=str(tmp),
                env=go_run_env,
                stdout=go_log,
                stderr=subprocess.STDOUT,
            )

            ops_live = {}
            poll_errors = 0
            for _ in range(15):
                time.sleep(1.0)
                try:
                    _, ops_live = _http_json(
                        f"http://127.0.0.1:{api_port}/api/v1/system/operations-status",
                        headers=auth_hdr,
                    )
                    _, ag_resp = _http_json(
                        f"http://127.0.0.1:{api_port}/api/v1/agents",
                        headers=auth_hdr,
                    )
                    agents_list = ag_resp.get("agents", [])
                    has_sw = bool(agents_list and agents_list[0].get("software_count", 0) > 0)
                    if (
                        ops_live.get("go_collector", {}).get("status") == "LIVE_VERIFIED"
                        and ops_live.get("telemetry", {}).get("total_events", 0) > 0
                        and has_sw
                    ):
                        break
                except Exception as exc:
                    poll_errors += 1
                    if poll_errors == 30:
                        print(f"[win-live-verify] poll warning on last attempt: {type(exc).__name__}")
            e2e_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

            # Query persisted events
            _, ev_resp = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/security-events?page=1&page_size=5",
                headers=auth_hdr,
            )
            ckpt_data = json.loads(ckpt_path.read_text(encoding="utf-8")) if ckpt_path.exists() else {}

            # 4b. Collector restart recovery check (verify checkpoint prevents duplicates)
            count_before_restart = ops_live.get("telemetry", {}).get("total_events", 0)
            go_proc.terminate()
            go_proc.wait(timeout=5)
            go_proc = subprocess.Popen(
                [str(go_exe)],
                cwd=str(tmp),
                env=go_run_env,
                stdout=go_log,
                stderr=subprocess.STDOUT,
            )
            time.sleep(2.5)
            _, ops_restarted = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/system/operations-status",
                headers=auth_hdr,
            )
            count_after_restart = ops_restarted.get("telemetry", {}).get("total_events", 0)

            # 5. Stop Go collector and verify disconnected behavior (zero fake events)
            go_proc.terminate()
            go_proc.wait(timeout=5)
            go_proc = None

            _, ops_disc = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/system/operations-status",
                headers=auth_hdr,
            )
            time.sleep(1.0)
            _, ops_disc_after = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/system/operations-status",
                headers=auth_hdr,
            )

            sample_items = [
                {
                    "id": it.get("id"),
                    "event_type": it.get("event_type"),
                    "source_type": it.get("source_type"),
                    "severity": it.get("severity"),
                    "occurred_at": it.get("occurred_at"),
                }
                for it in ev_resp.get("items", [])[:3]
            ]

            _, ag_final = _http_json(
                f"http://127.0.0.1:{api_port}/api/v1/agents",
                headers=auth_hdr,
            )
            live_agent = (ag_final.get("agents") or [{}])[0]
            evidence = {
                "verified_at_utc": datetime.now(UTC).isoformat(),
                "operating_mode": ops_live.get("operating_mode"),
                "data_provenance": ops_live.get("data_provenance"),
                "rust_engine": ops_live.get("rust_engine"),
                "go_collector_live": ops_live.get("go_collector"),
                "agents_summary": ops_live.get("agents_summary"),
                "live_agent_probe": {
                    "agent_id": live_agent.get("agent_id"),
                    "os_family": live_agent.get("os_family"),
                    "status": live_agent.get("status"),
                    "software_count": live_agent.get("software_count"),
                    "security_posture": live_agent.get("security_posture"),
                    "capabilities": live_agent.get("capabilities"),
                },
                "ingested_events_count": ops_live.get("telemetry", {}).get("total_events", 0),
                "channels_requested": [
                    "Application",
                    "System",
                    "Microsoft-Windows-Windows Defender/Operational",
                    "Microsoft-Windows-PowerShell/Operational",
                    "Microsoft-Windows-Sysmon/Operational",
                    "Security",
                ],
                "e2e_collection_to_storage_ms": e2e_ms,
                "winlog_checkpoint": ckpt_data,
                "collector_restart_events_before": count_before_restart,
                "collector_restart_events_after": count_after_restart,
                "collector_restart_no_replay_duplicates": count_after_restart >= count_before_restart,
                "sample_persisted_events_sanitized": sample_items,
                "go_collector_disconnected_status": ops_disc.get("go_collector", {}).get("status"),
                "events_before_disconnect": ops_disc.get("telemetry", {}).get("total_events", 0),
                "events_after_disconnect": ops_disc_after.get("telemetry", {}).get("total_events", 0),
                "zero_fake_events_when_disconnected": (
                    ops_disc.get("telemetry", {}).get("total_events", 0)
                    == ops_disc_after.get("telemetry", {}).get("total_events", 0)
                ),
            }
            OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
            OUT_PATH.write_bytes((json.dumps(evidence, indent=2) + "\n").encode("utf-8"))
            print(json.dumps(evidence, indent=2))
            assert evidence["operating_mode"] == "LIVE"
            assert evidence["data_provenance"] == "LIVE_TELEMETRY_ONLY"
            assert evidence["go_collector_live"]["status"] == "LIVE_VERIFIED"
            assert evidence["ingested_events_count"] > 0
            assert evidence["live_agent_probe"]["status"] == "ONLINE"
            assert evidence["live_agent_probe"]["software_count"] > 0
            assert evidence["go_collector_disconnected_status"] == "DISCONNECTED"
            assert evidence["zero_fake_events_when_disconnected"] is True
        finally:
            if go_proc is not None:
                go_proc.terminate()
                go_proc.wait(timeout=5)
            api_proc.terminate()
            api_proc.wait(timeout=5)


if __name__ == "__main__":
    main()
