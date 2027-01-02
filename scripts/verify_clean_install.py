"""Section 20: Independent Clean Installation & Fresh Environment Verification."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        clean_root = Path(td) / "bankshield-clean-install"
        # Copy tracked + clean source files (excluding local DBs, venv, node_modules, logs, caches)
        ignore_fn = shutil.ignore_patterns(
            ".venv", "node_modules", "*.db", "*.db-*", "data", "logs", "mlruns", "__pycache__", ".pytest_cache", "dist"
        )
        shutil.copytree(ROOT, clean_root, ignore=ignore_fn)

        # Copy current working Phase 11 artifacts if running pre-tag or compare against clean tree
        py_exe = str(ROOT / ".venv" / "Scripts" / "python.exe")
        alembic_exe = str(ROOT / ".venv" / "Scripts" / "alembic.exe")
        clean_db = Path(td) / "clean_install.db"

        env = dict(os.environ)
        env["APP_ENV"] = "development"
        env["OPERATING_MODE"] = "SIMULATION"
        env["SIMULATION_MODE"] = "true"
        env["DATABASE_URL"] = f"sqlite:///{clean_db}"
        env["JWT_SECRET_KEY"] = "clean-install-ephemeral-signing-key-32-chars"
        env["MLFLOW_TRACKING_URI"] = str((Path(td) / "mlruns").as_uri())

        # 1. Fresh Alembic migration from scratch
        subprocess.run([alembic_exe, "upgrade", "head"], cwd=str(clean_root / "backend"), env=env, check=True)

        # 2. Seed synthetic RBAC + Fraud ML + Demo Verification on clean DB
        clean_backend = str(clean_root / "backend")
        verify_code = f"""
import json
from pathlib import Path
import app.enterprise.observability_dr_devsecops as obs_mod
import app.enterprise.zero_trust_crypto_privacy as zt_mod
import app.forensics.vault_engine as vault_mod
from app.core.database import SessionLocal
from app.core.seed import seed_rbac_and_users
from app.banking.synthetic_generator import generate_synthetic_dataset
from app.fraud.model_lifecycle import train_and_evaluate_suite
from app.enterprise.observability_dr_devsecops import create_encrypted_backup, run_full_application_recovery_drill
from app.ledger.service import reconcile_ledger
from app.models.iam import User
from sqlalchemy import select

tp = Path(r"{td}")
vault_mod.VAULT_ROOT = tp / "vault"
zt_mod.ANCHOR_ROOT = tp / "anchors"
obs_mod.BACKUP_ROOT = tp / "backups"
obs_mod.DR_ISOLATED_ROOT = tp / "dr"

with SessionLocal() as db:
    seed_rbac_and_users(db, demo_password="CleanInstall!Synthetic#2026")
    generate_synthetic_dataset(db, profile_name="micro", seed=20261250)
    ml = train_and_evaluate_suite(db, profile="micro", seed=20261250, fraud_prevalence=0.02)
    adm = db.execute(select(User).where(User.email == "soc.admin@bankshield.local")).scalar_one()
    mgr = db.execute(select(User).where(User.email == "soc.manager@bankshield.local")).scalar_one()
    b_job, b_art = create_encrypted_backup(db, actor_user_id=adm.id, actor_email=adm.email)
    db.commit()
    dr = run_full_application_recovery_drill(db, requester_id=adm.id, approver_id=mgr.id, approver_email=mgr.email)
    rec = reconcile_ledger(db)
    print(json.dumps({{
        "ml_recommended": ml.get("recommended_default"),
        "backup_code": b_job.backup_code,
        "dr_passed": dr["passed"],
        "dr_rto_s": dr["complete_application_rto_seconds"],
        "ledger_balanced": rec["balanced"],
        "ledger_delta_paise": abs(int(rec["total_debits_paise"]) - int(rec["total_credits_paise"])),
    }}))
"""
        res = subprocess.run(
            [py_exe, "-c", verify_code],
            cwd=clean_backend,
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print("CLEAN_INSTALL_STDOUT:", res.stdout)
            print("CLEAN_INSTALL_STDERR:", res.stderr)
            raise RuntimeError(f"Clean install step 2 failed with exit {res.returncode}")
        print("CLEAN_INSTALL_RESULT:", res.stdout.strip().splitlines()[-1])

        # 3. Verify release manifest & Ed25519 signature if present
        sig_path = ROOT / "release" / "release-manifest.sig.json"
        man_path = ROOT / "release" / "release-manifest.json"
        if sig_path.exists() and man_path.exists():
            from cryptography.hazmat.primitives import serialization

            mb = man_path.read_bytes()
            sig = json.loads(sig_path.read_text(encoding="utf-8"))
            pub = serialization.load_pem_public_key(sig["public_key_pem"].encode("ascii"))
            pub.verify(base64.b64decode(sig["signature_b64"]), mb)
            assert hashlib.sha256(mb).hexdigest() == sig["manifest_sha256"]
            print("RELEASE_SIGNATURE_VERIFIED:", sig["manifest_sha256"])


if __name__ == "__main__":
    main()
