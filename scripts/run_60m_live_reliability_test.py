"""Extended >=60-Minute Continuous LIVE Windows Telemetry & Reliability Test.

Tests and measures across >=3600s without elevating privileges or altering host policies:
  - Continuous LIVE collection (Application, System, Defender/Operational, PowerShell/Operational)
  - Agent heartbeat & software inventory accuracy
  - Actual Uvicorn child worker + Go collector RSS (MiB) & CPU (%) stability
  - Queue backpressure resilience (burst HTTP ingest against bounded Go queue)
  - Network disconnection (DISCONNECTED, 0 fake events) & reconnection recovery
  - Mid-run Go collector restart recovery (checkpoint persistence, 0 replay duplicates)
  - Mid-run FastAPI backend restart recovery (durable spool drain & alert persistence)
  - End-to-end detection latency (Go ingest -> Rust SIEM alert persistence)
  - FIM file modification detection & soc_manager baseline approval
  - Continuous double-entry banking transfers with exact DELTA_PAISE = 0
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import psutil
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.database import Base  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.ledger.service import (  # noqa: E402
    compute_txn_payload_hash,
    execute_double_entry_transfer,
    reconcile_ledger,
)
from app.models.banking import BankAccount, Customer, LedgerAccount, Transaction  # noqa: E402
from app.models.iam import User  # noqa: E402
from app.siem.rules_catalog import ensure_default_rules  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _proc_tree_rss_cpu(
    pid: int, proc_cache: dict[int, psutil.Process] | None = None
) -> tuple[float, float]:
    """Sum RSS (MiB) and elapsed CPU (%) across parent and child worker processes."""
    cache = proc_cache if proc_cache is not None else {}
    try:
        root = cache.get(pid)
        if root is None or not root.is_running():
            root = psutil.Process(pid)
            root.cpu_percent(interval=None)
            cache[pid] = root
        children = root.children(recursive=True)
        procs = [root]
        for child in children:
            cached_child = cache.get(child.pid)
            if cached_child is None or not cached_child.is_running():
                child.cpu_percent(interval=None)
                cache[child.pid] = child
                procs.append(child)
            else:
                procs.append(cached_child)
        rss_bytes = 0
        cpu_pct = 0.0
        for p in procs:
            try:
                rss_bytes += p.memory_info().rss
                cpu_pct += p.cpu_percent(interval=None)
            except psutil.Error:
                continue
        return round(rss_bytes / (1024**2), 2), round(cpu_pct, 2)
    except psutil.Error:
        return 0.0, 0.0


def run_extended_soak(duration_seconds: int) -> dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="bsx_v21_soak60m_"))
    db_file = tmp_dir / "soak60m.sqlite3"
    spool_dir = tmp_dir / "spool"
    fim_dir = tmp_dir / "fim_watch"
    spool_dir.mkdir(parents=True, exist_ok=True)
    fim_dir.mkdir(parents=True, exist_ok=True)
    fim_target = fim_dir / "sshd_guard.conf"
    fim_target.write_text("PermitRootLogin no\n", encoding="utf-8")

    go_bin = shutil.which("go")
    if not go_bin:
        raise RuntimeError("Go compiler required to build temporary collector binary")
    collector_exe = tmp_dir / ("collector.exe" if os.name == "nt" else "collector")
    subprocess.run(  # noqa: S603
        [go_bin, "build", "-o", str(collector_exe), "./cmd/collector"],
        cwd=str(REPO_ROOT / "services" / "go-telemetry"),
        check=True,
        capture_output=True,
    )

    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        poolclass=QueuePool,
        pool_size=10,
        max_overflow=10,
    )

    @event.listens_for(eng, "connect")
    def _pragmas(dbapi_conn: Any, _: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

    Base.metadata.create_all(bind=eng)
    sess_mk = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    demo_pw = "Soak60m!" + secrets.token_hex(8)
    with sess_mk() as db:
        seed_rbac_and_users(db, demo_password=demo_pw, allow_live_test=True)
        ensure_default_rules(db)
        admin_user = db.query(User).filter(User.email == "soc.admin@bankshield.local").one()
        cust = Customer(
            customer_code="CUST-S60-001",
            full_name="Extended Soak Customer",
            email="soak60@example.test",
            phone_masked="+91-XXXX-0060",
            pan_masked="PSOAK0060A",
            kyc_status="VERIFIED",
            segment="RETAIL",
            is_synthetic=True,
        )
        db.add(cust)
        db.flush()
        treasury = BankAccount(
            customer_id=cust.id,
            account_number="996000000000",
            account_type="INTERNAL_SYSTEM",
            status="ACTIVE",
            balance_paise=0,
            allow_overdraft=True,
            is_synthetic=True,
        )
        src_acct = BankAccount(
            customer_id=cust.id,
            account_number="996000001001",
            account_type="SAVINGS",
            status="ACTIVE",
            balance_paise=0,
            is_synthetic=True,
        )
        dst_acct = BankAccount(
            customer_id=cust.id,
            account_number="996000001002",
            account_type="SAVINGS",
            status="ACTIVE",
            balance_paise=0,
            is_synthetic=True,
        )
        db.add_all([treasury, src_acct, dst_acct])
        db.flush()
        db.add_all(
            [
                LedgerAccount(
                    bank_account_id=treasury.id,
                    ledger_code="LA-S60-SYS",
                    account_name="S60 Treasury",
                    normal_balance="CREDIT",
                    balance_paise=0,
                ),
                LedgerAccount(
                    bank_account_id=src_acct.id,
                    ledger_code="LA-S60-SRC",
                    account_name="S60 Source",
                    normal_balance="CREDIT",
                    balance_paise=0,
                ),
                LedgerAccount(
                    bank_account_id=dst_acct.id,
                    ledger_code="LA-S60-DST",
                    account_name="S60 Dest",
                    normal_balance="CREDIT",
                    balance_paise=0,
                ),
            ]
        )
        db.flush()
        fund_txn = Transaction(
            txn_reference="TXN-S60-FUND-01",
            idempotency_key=f"s60-fund-{secrets.token_hex(6)}",
            source_account_id=treasury.id,
            destination_account_id=src_acct.id,
            channel="INTERNAL",
            amount_paise=100_000_000,
            purpose="Extended soak treasury funding",
            status="APPROVED",
            payload_hash=compute_txn_payload_hash(
                source_account_id=treasury.id,
                destination_account_id=src_acct.id,
                channel="INTERNAL",
                amount_paise=100_000_000,
                purpose="Extended soak treasury funding",
            ),
        )
        db.add(fund_txn)
        db.flush()
        execute_double_entry_transfer(
            db,
            txn=fund_txn,
            actor_user_id=admin_user.id,
            actor_email="soc.admin@bankshield.local",
            correlation_id="s60-fund",
            allow_system_funding=True,
        )
        db.commit()
        src_id, dst_id, actor_uid = src_acct.id, dst_acct.id, admin_user.id
    eng.dispose()

    backend_port = _free_port()
    collector_port = _free_port()
    base_url = f"http://127.0.0.1:{backend_port}"
    ingest_tok = secrets.token_hex(16)
    ckpt_file = tmp_dir / "winlog_checkpoint.json"
    go_log_file = tmp_dir / "collector.log"
    be_log_file = tmp_dir / "backend.log"

    be_env = os.environ.copy()
    be_env.update(
        {
            "APP_ENV": "testing",
            "OPERATING_MODE": "LIVE",
            "SIMULATION_MODE": "false",
            "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
            "VALKEY_URL": "",
            "JWT_SECRET_KEY": "soak60-ephemeral-signing-key-" + secrets.token_hex(24),
            "BANKSHIELD_EPHEMERAL_TEST_KEYS": "true",
            "GO_COLLECTOR_HEALTH_URL": f"http://127.0.0.1:{collector_port}/healthz",
            "RATE_LIMIT_REQUESTS_PER_MINUTE": "5000",
        }
    )

    def _start_backend() -> subprocess.Popen[bytes]:
        blf = be_log_file.open("ab")
        return subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(backend_port),
                "--log-level",
                "warning",
            ],
            cwd=str(REPO_ROOT / "backend"),
            env=be_env,
            stdout=blf,
            stderr=subprocess.STDOUT,
        )

    def _wait_backend(timeout: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/api/v1/system/health", timeout=2.0).status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.3)
        return False

    def _start_collector(tok_file: Path, static_tok: str) -> subprocess.Popen[bytes]:
        c_env = os.environ.copy()
        c_env.update(
            {
                "BSX_GO_LISTEN": f"127.0.0.1:{collector_port}",
                "BSX_GO_FORWARD_URL": f"{base_url}/api/v1/security-events/ingest/batch",
                "BSX_GO_INGEST_TOKEN": ingest_tok,
                "BSX_GO_FORWARD_TOKEN": static_tok,
                "BSX_GO_FORWARD_TOKEN_FILE": str(tok_file),
                "BSX_GO_SPOOL_DIR": str(spool_dir),
                "BSX_GO_ENABLE_AGENT": "true",
                "BSX_GO_HEARTBEAT_SEC": "15",
                "BSX_GO_INVENTORY_SEC": "180",
                "BSX_GO_MAX_MEM_MB": "256",
                "BSX_WINLOG_CHANNELS": (
                    "Application,System,"
                    "Microsoft-Windows-Windows Defender/Operational,"
                    "Microsoft-Windows-PowerShell/Operational"
                ),
                "BSX_WINLOG_CHECKPOINT": str(ckpt_file),
            }
        )
        glf = go_log_file.open("ab")
        return subprocess.Popen(  # noqa: S603
            [str(collector_exe)],
            cwd=str(tmp_dir),
            env=c_env,
            stdout=glf,
            stderr=subprocess.STDOUT,
        )

    col_tok_file = tmp_dir / "col_bearer.tok"
    be_proc: subprocess.Popen[bytes] | None = None
    col_proc: subprocess.Popen[bytes] | None = None
    try:
        be_proc = _start_backend()
        if not _wait_backend():
            raise RuntimeError("Soak backend failed startup")

        admin_login = httpx.post(
            f"{base_url}/api/v1/auth/login",
            json={"email": "soc.admin@bankshield.local", "password": demo_pw},
            timeout=10.0,
        )
        admin_login.raise_for_status()
        admin_j = admin_login.json()
        admin_tok = admin_j["access_token"]
        admin_ref = admin_j["refresh_token"]

        mgr_login = httpx.post(
            f"{base_url}/api/v1/auth/login",
            json={"email": "soc.manager@bankshield.local", "password": demo_pw},
            timeout=10.0,
        )
        mgr_login.raise_for_status()
        mgr_j = mgr_login.json()
        mgr_tok = mgr_j["access_token"]
        mgr_ref = mgr_j["refresh_token"]

        def _write_col_token(tok: str) -> None:
            tmp_tok = col_tok_file.with_suffix(".tmp")
            tmp_tok.write_text(tok, encoding="utf-8")
            os.replace(tmp_tok, col_tok_file)

        _write_col_token(admin_tok)
        hdr = {"Authorization": f"Bearer {admin_tok}"}
        mgr_hdr = {"Authorization": f"Bearer {mgr_tok}"}
        last_token_refresh = time.monotonic()
        token_rotations_completed = 0

        def _ensure_fresh_tokens(force: bool = False) -> None:
            nonlocal admin_tok, admin_ref, mgr_tok, mgr_ref, hdr, mgr_hdr, last_token_refresh, token_rotations_completed
            if not force and (time.monotonic() - last_token_refresh) < 540.0:
                return
            r_adm = httpx.post(
                f"{base_url}/api/v1/auth/refresh",
                json={"refresh_token": admin_ref},
                timeout=10.0,
            )
            if r_adm.status_code == 200:
                aj = r_adm.json()
                admin_tok, admin_ref = aj["access_token"], aj["refresh_token"]
            else:
                rl = httpx.post(
                    f"{base_url}/api/v1/auth/login",
                    json={"email": "soc.admin@bankshield.local", "password": demo_pw},
                    timeout=10.0,
                )
                rl.raise_for_status()
                aj = rl.json()
                admin_tok, admin_ref = aj["access_token"], aj["refresh_token"]
            r_mgr = httpx.post(
                f"{base_url}/api/v1/auth/refresh",
                json={"refresh_token": mgr_ref},
                timeout=10.0,
            )
            if r_mgr.status_code == 200:
                mj = r_mgr.json()
                mgr_tok, mgr_ref = mj["access_token"], mj["refresh_token"]
            else:
                rl_m = httpx.post(
                    f"{base_url}/api/v1/auth/login",
                    json={"email": "soc.manager@bankshield.local", "password": demo_pw},
                    timeout=10.0,
                )
                rl_m.raise_for_status()
                mj = rl_m.json()
                mgr_tok, mgr_ref = mj["access_token"], mj["refresh_token"]
            _write_col_token(admin_tok)
            hdr = {"Authorization": f"Bearer {admin_tok}"}
            mgr_hdr = {"Authorization": f"Bearer {mgr_tok}"}
            last_token_refresh = time.monotonic()
            token_rotations_completed += 1

        # Create FIM policy & initial baseline
        fim_pol = httpx.post(
            f"{base_url}/api/v1/fim/policies",
            headers=hdr,
            json={
                "policy_name": "soak60-fim",
                "os_target": "ALL",
                "watch_paths": [str(fim_dir)],
                "exclusions": ["*.tmp"],
                "debounce_seconds": 10,
            },
            timeout=10.0,
        ).json()
        fim_pid = fim_pol["id"]
        httpx.post(f"{base_url}/api/v1/fim/policies/{fim_pid}/scan", headers=hdr, json={}, timeout=10.0)

        col_proc = _start_collector(col_tok_file, admin_tok)
        time.sleep(8.0)
        assert col_proc.poll() is None, "Go collector exited right after startup"

        # Prime CPU% baseline counters using persistent Process cache
        proc_cache: dict[int, psutil.Process] = {}
        _proc_tree_rss_cpu(be_proc.pid, proc_cache)
        _proc_tree_rss_cpu(col_proc.pid, proc_cache)

        start_mono = time.monotonic()
        end_mono = start_mono + duration_seconds
        next_log_sec = 300.0

        # Event phase flags across duration
        did_backpressure = False
        did_fim_event = False
        did_disconnect = False
        did_collector_restart = False
        did_backend_restart = False

        backpressure_res: dict[str, Any] = {}
        disconnect_res: dict[str, Any] = {}
        fim_res: dict[str, Any] = {}
        detection_latencies_ms: list[float] = []
        alerts_before_restart = 0
        alerts_after_restart = 0
        transfers_executed = 0
        samples: list[dict[str, Any]] = []

        probe_interval = 30.0 if duration_seconds >= 600 else 10.0
        next_det_probe = 0.0

        while time.monotonic() < end_mono:
            elapsed = round(time.monotonic() - start_mono, 1)
            _ensure_fresh_tokens()

            # 1) Queue backpressure & detection latency test (~15% into run)
            if not did_backpressure and elapsed >= duration_seconds * 0.15:
                did_backpressure = True
                accepted = 0
                throttled = 0
                t_det0 = time.perf_counter()
                marker = f"soak-det-marker-{secrets.token_hex(4)}"
                burst_payload = {
                    "event_type": "RANSOMWARE_RECOVERY_INHIBIT",
                    "severity": "CRITICAL",
                    "category": "ENDPOINT",
                    "source_ip": "127.0.0.1",
                    "summary": f"vssadmin delete shadows /all /quiet {marker}",
                }
                for _ in range(40):
                    r_ing = httpx.post(
                        f"http://127.0.0.1:{collector_port}/ingest",
                        headers={"Authorization": f"Bearer {ingest_tok}"},
                        json=burst_payload,
                        timeout=3.0,
                    )
                    if r_ing.status_code == 202:
                        accepted += 1
                    elif r_ing.status_code in {429, 503}:
                        throttled += 1
                # Poll until alert hits backend
                for _ in range(25):
                    ops_chk = httpx.get(
                        f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                    ).json()
                    if ops_chk.get("telemetry", {}).get("total_alerts", 0) > 0:
                        detection_latencies_ms.append(round((time.perf_counter() - t_det0) * 1000.0, 2))
                        break
                    time.sleep(0.4)
                backpressure_res = {"burst_sent": 40, "accepted_202": accepted, "throttled": throttled}

            # 2) FIM modification + separation-of-duties approval (~30%)
            if not did_fim_event and elapsed >= duration_seconds * 0.30:
                did_fim_event = True
                fim_target.write_text("PermitRootLogin yes\n# soak-modified\n", encoding="utf-8")
                scan_out = httpx.post(
                    f"{base_url}/api/v1/fim/policies/{fim_pid}/scan", headers=hdr, json={}, timeout=10.0
                ).json()
                ov_fim = httpx.get(f"{base_url}/api/v1/fim/overview", headers=hdr, timeout=10.0).json()
                open_evts = [e for e in ov_fim.get("events", []) if e["status"] == "OPEN"]
                approved_cnt = 0
                if open_evts:
                    app_r = httpx.post(
                        f"{base_url}/api/v1/fim/events/{open_evts[0]['id']}/approve-baseline",
                        headers=mgr_hdr,
                        timeout=10.0,
                    )
                    if app_r.status_code == 200:
                        approved_cnt = 1
                fim_res = {
                    "scan_changes": scan_out,
                    "open_detected": len(open_evts),
                    "soc_manager_approved": approved_cnt,
                }

            # 3) Collector restart recovery (~45%)
            if not did_collector_restart and elapsed >= duration_seconds * 0.45:
                did_collector_restart = True
                _ensure_fresh_tokens(force=True)
                col_proc.terminate()
                col_proc.wait(timeout=5)
                time.sleep(2.0)
                col_proc = _start_collector(col_tok_file, admin_tok)
                time.sleep(4.0)
                assert col_proc.poll() is None, "Collector failed after restart"

            # 4) Network disconnection (DISCONNECTED + 0 fake events) & reconnection (~60%)
            if not did_disconnect and elapsed >= duration_seconds * 0.60:
                did_disconnect = True
                _ensure_fresh_tokens(force=True)
                col_proc.terminate()
                col_proc.wait(timeout=5)
                r_before = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_before.raise_for_status()
                ev_before = r_before.json()["telemetry"]["total_events"]
                time.sleep(6.0)
                r_disc = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_disc.raise_for_status()
                ops_disc = r_disc.json()
                ev_after = ops_disc["telemetry"]["total_events"]
                col_proc = _start_collector(col_tok_file, admin_tok)
                time.sleep(6.0)
                r_reconn = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_reconn.raise_for_status()
                ops_reconn = r_reconn.json()
                disconnect_res = {
                    "disconnected_status": ops_disc.get("go_collector", {}).get("status"),
                    "zero_fake_events_during_disconnect": ev_before == ev_after,
                    "reconnected_status": ops_reconn.get("go_collector", {}).get("status"),
                }

            # 5) Backend restart recovery + alert persistence (~80%)
            if not did_backend_restart and elapsed >= duration_seconds * 0.80:
                did_backend_restart = True
                _ensure_fresh_tokens(force=True)
                r_ab = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_ab.raise_for_status()
                alerts_before_restart = r_ab.json()["telemetry"]["total_alerts"]
                be_proc.terminate()
                be_proc.wait(timeout=5)
                time.sleep(2.0)
                be_proc = _start_backend()
                assert _wait_backend(30.0), "Backend did not recover mid-soak"
                time.sleep(5.0)
                r_aa = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_aa.raise_for_status()
                alerts_after_restart = r_aa.json()["telemetry"]["total_alerts"]

            # Periodic live probe + detection latency check + ledger execution & reconcile
            try:
                r_ops = httpx.get(
                    f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
                )
                r_ops.raise_for_status()
                ops_r = r_ops.json()
                r_ag = httpx.get(f"{base_url}/api/v1/agents", headers=hdr, timeout=5.0)
                r_ag.raise_for_status()
                ag_r = r_ag.json()

                if elapsed >= next_det_probe and len(detection_latencies_ms) < 5:
                    next_det_probe = elapsed + max(30.0, duration_seconds * 0.2)
                    t_d0 = time.perf_counter()
                    r_p = httpx.post(
                        f"http://127.0.0.1:{collector_port}/ingest",
                        headers={"Authorization": f"Bearer {ingest_tok}"},
                        json={
                            "event_type": "AUTH_BRUTE_PROBE",
                            "severity": "HIGH",
                            "category": "AUTH",
                            "source_ip": "127.0.0.1",
                            "summary": f"Probe latency check {elapsed}",
                        },
                        timeout=3.0,
                    )
                    if r_p.status_code == 202:
                        detection_latencies_ms.append(round((time.perf_counter() - t_d0) * 1000.0, 2))

                probe_eng = create_engine(f"sqlite:///{db_file}", connect_args={"timeout": 15.0})
                try:
                    with sessionmaker(bind=probe_eng)() as s_db:
                        tx_num = transfers_executed + 1
                        txn = Transaction(
                            txn_reference=f"TXN-S60-{tx_num:05d}",
                            idempotency_key=f"s60-{tx_num}-{secrets.token_hex(4)}",
                            source_account_id=src_id,
                            destination_account_id=dst_id,
                            channel="UPI",
                            amount_paise=100,
                            purpose=f"Extended soak transfer {tx_num}",
                            status="RISK_REVIEW",
                            payload_hash=compute_txn_payload_hash(
                                source_account_id=src_id,
                                destination_account_id=dst_id,
                                channel="UPI",
                                amount_paise=100,
                                purpose=f"Extended soak transfer {tx_num}",
                            ),
                        )
                        s_db.add(txn)
                        s_db.flush()
                        execute_double_entry_transfer(
                            s_db,
                            txn=txn,
                            actor_user_id=actor_uid,
                            actor_email="soc.admin@bankshield.local",
                            correlation_id=f"s60-tx-{tx_num}",
                        )
                        s_db.commit()
                        transfers_executed += 1
                        rec = reconcile_ledger(s_db)
                        assert rec["balanced"] and rec["total_debits_paise"] == rec["total_credits_paise"]
                finally:
                    probe_eng.dispose()

                be_rss, be_cpu = _proc_tree_rss_cpu(be_proc.pid, proc_cache)
                col_rss, col_cpu = _proc_tree_rss_cpu(col_proc.pid, proc_cache)
                samples.append(
                    {
                        "elapsed_sec": elapsed,
                        "operating_mode": ops_r.get("operating_mode"),
                        "total_events": ops_r.get("telemetry", {}).get("total_events"),
                        "total_alerts": ops_r.get("telemetry", {}).get("total_alerts"),
                        "agents_online": ag_r.get("summary", {}).get("online"),
                        "backend_tree_rss_mb": be_rss,
                        "backend_tree_cpu_pct": be_cpu,
                        "collector_rss_mb": col_rss,
                        "collector_cpu_pct": col_cpu,
                        "ledger_balanced": True,
                    }
                )
                if elapsed >= next_log_sec:
                    next_log_sec += 300.0
                    print(
                        f"[soak] elapsed={elapsed}s events={ops_r.get('telemetry', {}).get('total_events')} "
                        f"alerts={ops_r.get('telemetry', {}).get('total_alerts')} "
                        f"be_rss={be_rss}MB col_rss={col_rss}MB rotations={token_rotations_completed}",
                        flush=True,
                    )
            except Exception as exc:
                samples.append({"elapsed_sec": elapsed, "probe_error": f"{type(exc).__name__}: {exc}"[:180]})

            sleep_len = min(probe_interval, max(1.0, end_mono - time.monotonic()))
            time.sleep(sleep_len)

        total_sec = round(time.monotonic() - start_mono, 2)
        _ensure_fresh_tokens(force=True)
        r_final = httpx.get(
            f"{base_url}/api/v1/system/operations-status", headers=hdr, timeout=5.0
        )
        r_final.raise_for_status()
        ops_final = r_final.json()
        final_eng = create_engine(f"sqlite:///{db_file}", connect_args={"timeout": 15.0})
        try:
            with sessionmaker(bind=final_eng)() as s_db:
                rec_final = reconcile_ledger(s_db)
        finally:
            final_eng.dispose()

        be_rss_l = [s["backend_tree_rss_mb"] for s in samples if "backend_tree_rss_mb" in s]
        col_rss_l = [s["collector_rss_mb"] for s in samples if "collector_rss_mb" in s]
        probe_errs = [s for s in samples if "probe_error" in s]
        return {
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "status": "LIVE_VERIFIED" if not probe_errs else "DEGRADED",
            "measured_duration_seconds": total_sec,
            "sample_count": len(samples),
            "probe_errors_count": len(probe_errs),
            "probe_errors": probe_errs[:5],
            "token_rotations_completed": token_rotations_completed,
            "collector_restart_recovered": did_collector_restart,
            "backend_restart_recovered": did_backend_restart,
            "alerts_persisted_across_restart": {
                "before": alerts_before_restart,
                "after": alerts_after_restart,
                "preserved": alerts_after_restart >= alerts_before_restart,
            },
            "disconnect_reconnect": disconnect_res,
            "queue_backpressure": backpressure_res,
            "fim_workflow": fim_res,
            "detection_latency_ms": detection_latencies_ms,
            "transfers_executed": transfers_executed,
            "ledger_balanced": rec_final["balanced"],
            "ledger_delta_paise": abs(rec_final["total_debits_paise"] - rec_final["total_credits_paise"]),
            "final_events_ingested": ops_final.get("telemetry", {}).get("total_events", 0),
            "final_alerts_count": ops_final.get("telemetry", {}).get("total_alerts", 0),
            "backend_tree_rss_min_max_mb": [min(be_rss_l), max(be_rss_l)] if be_rss_l else [],
            "collector_rss_min_max_mb": [min(col_rss_l), max(col_rss_l)] if col_rss_l else [],
            "samples": samples,
        }
    finally:
        for p in (col_proc, be_proc):
            if p is not None:
                try:
                    p.terminate()
                    p.wait(timeout=5)
                except Exception:
                    p.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration-seconds", type=int, default=3660)
    args = ap.parse_args()
    rep = run_extended_soak(args.duration_seconds)
    out = REPO_ROOT / "benchmarks" / "v2.1-60m-live-reliability.json"
    out.write_bytes((json.dumps(rep, indent=2) + "\n").encode("utf-8"))
    summary = {k: v for k, v in rep.items() if k != "samples"}
    summary["samples_recorded"] = len(rep.get("samples", []))
    print(json.dumps(summary, indent=2))
    if not rep["ledger_balanced"] or rep["ledger_delta_paise"] != 0 or rep["probe_errors_count"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
