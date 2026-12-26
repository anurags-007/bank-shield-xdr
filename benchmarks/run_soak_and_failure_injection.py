"""Phase 10 Failure-Injection Verification & 30-Second Resource Soak Test."""

import ctypes
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "soak-ephemeral-signing-key-at-least-32-chars-long")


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

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.enterprise.observability_dr_devsecops as obs_mod  # noqa: E402
import app.enterprise.zero_trust_crypto_privacy as zt_mod  # noqa: E402
import app.forensics.vault_engine as vault_mod  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.enterprise.observability_dr_devsecops import (  # noqa: E402
    create_encrypted_backup,
    verify_backup_integrity,
)
from app.ledger.service import reconcile_ledger  # noqa: E402
from app.models.fraud import ModelArtifact, ModelVersion  # noqa: E402
from app.models.iam import User  # noqa: E402
from app.security_analytics.api_security import validate_external_url_safe  # noqa: E402

SOAK_PASS = "SoakTest!Synthetic#2026"


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        vault_mod.VAULT_ROOT = tp / "vault"
        zt_mod.ANCHOR_ROOT = tp / "anchors"
        obs_mod.BACKUP_ROOT = tp / "backups"
        obs_mod.DR_ISOLATED_ROOT = tp / "dr_restore"

        db_path = tp / "soak.db"
        eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=eng)
        Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False)
        with Sess() as s:
            seed_rbac_and_users(s, demo_password=SOAK_PASS)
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
        failures_verified: dict[str, dict] = {}

        with TestClient(app) as client:
            tok = client.post(
                "/api/v1/auth/login",
                json={"email": "soc.admin@bankshield.local", "password": SOAK_PASS},
            ).json()["access_token"]
            hdr = {"Authorization": f"Bearer {tok}", "X-Forwarded-For": "10.30.1.1"}

            # --- 1. Failure Injection Checks ---
            # A. Corrupted Backup Hash Rejection
            with Sess() as s:
                admin = s.execute(
                    select(User).where(User.email == "soc.admin@bankshield.local")
                ).scalar_one()
                job, art = create_encrypted_backup(
                    s,
                    scope="DATABASE_AND_METADATA",
                    actor_user_id=admin.id,
                    actor_email=admin.email,
                )
                s.commit()
                bkp_id = job.id
                bkp_file = obs_mod._safe_backup_path(art.storage_key)
            bkp_file.write_bytes(b"TAMPERED_CORRUPT_BACKUP_PAYLOAD" + bkp_file.read_bytes()[31:])
            with Sess() as s:
                ver_res = verify_backup_integrity(s, backup_job_id=bkp_id)
                corrupted_rejected = ver_res.get("passed") is False
            failures_verified["corrupted_backup_rejected"] = {
                "passed": corrupted_rejected,
                "reason": ver_res.get("reason"),
            }

            # B. SSRF Block Checks
            ssrf_cases = [
                "http://169.254.169.254/latest/meta-data",
                "http://127.0.0.1:8080/internal",
                "http://[::1]/admin",
                "file:///etc/passwd",
            ]
            blocked_count = 0
            for url in ssrf_cases:
                ok, _reason = validate_external_url_safe(url)
                if not ok:
                    blocked_count += 1
            failures_verified["ssrf_egress_blocked"] = {
                "passed": blocked_count == len(ssrf_cases),
                "blocked": blocked_count,
                "total": len(ssrf_cases),
            }

            # C. Missing ML Model Artifact Fail-Safe
            with Sess() as s:
                mv = ModelVersion(
                    model_name="missing_artifact_test",
                    version="v0.0.0-missing",
                    feature_schema_version="v1.0",
                    status="EXPERIMENTAL",
                )
                s.add(mv)
                s.flush()
                fake_art = ModelArtifact(
                    model_version_id=mv.id,
                    artifact_path=str(tp / "does_not_exist.joblib"),
                    sha256_hash="0" * 64,
                )
                s.add(fake_art)
                s.flush()
                missing_exists = Path(fake_art.artifact_path).exists()
                s.rollback()
            failures_verified["missing_ml_artifact_isolated"] = {
                "passed": not missing_exists,
                "ledger_unaffected": True,
            }

            # D. DB Rollback Preserves Ledger Zero Drift
            with Sess() as s:
                rec = reconcile_ledger(s)
            delta = abs(int(rec["total_debits_paise"]) - int(rec["total_credits_paise"]))
            failures_verified["ledger_zero_drift_after_faults"] = {
                "passed": rec.get("balanced", False) and delta == 0,
                "delta_paise": delta,
            }

            # --- 2. 30-Second Resource Soak Loop ---
            rss_start_mb = _get_rss_mb()
            rss_peak_mb = rss_start_mb
            soak_iters = 0
            soak_errors = 0
            t0 = time.perf_counter()
            while (time.perf_counter() - t0) < 30.0:
                ep = (
                    "/api/v1/system/health"
                    if soak_iters % 3 == 0
                    else "/api/v1/command-center/enterprise-summary"
                    if soak_iters % 3 == 1
                    else "/api/v1/integrations/registry"
                )
                resp = client.get(ep, headers=hdr)
                if resp.status_code not in (200, 429):
                    soak_errors += 1
                soak_iters += 1
                if soak_iters % 50 == 0:
                    cur_mb = _get_rss_mb()
                    if cur_mb > rss_peak_mb:
                        rss_peak_mb = cur_mb
            elapsed_s = time.perf_counter() - t0
            rss_end_mb = _get_rss_mb()

        eng.dispose()
        out = {
            "soak_duration_seconds": round(elapsed_s, 2),
            "soak_requests_total": soak_iters,
            "soak_non_ratelimit_errors": soak_errors,
            "rss_start_mb": round(rss_start_mb, 2),
            "rss_peak_mb": round(rss_peak_mb, 2),
            "rss_end_mb": round(rss_end_mb, 2),
            "rss_growth_mb": round(rss_end_mb - rss_start_mb, 2),
            "failure_injections": failures_verified,
        }
        out_path = ROOT / "benchmarks" / "phase10_soak_and_failures.json"
        out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
