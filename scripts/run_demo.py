r"""Reproducible BANK-SHIELD XDR End-to-End Scenarios 1-8 Lifecycle Runner.

Executes real application APIs via FastAPI TestClient against an isolated demo database:
- Scenario 4: Maker-Checker Self-Approval Violation (Blocked + Audited)
- Scenarios 1, 2, 3, 5, 6, 7, 8: Multi-Domain Event -> SIEM -> Graph -> Incident
  -> Dual-Control TOTP SOAR -> Forensics AES-256-GCM -> Ed25519 Signed Checkpoint
  -> Compliance Evidence -> Executive PDF Report -> Full 13-Stage DR Recovery

Usage:
    Push-Location backend; ..\.venv\Scripts\python.exe ..\scripts\run_demo.py; Pop-Location
"""

import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("APP_ENV", "testing")
os.environ["OPERATING_MODE"] = "SIMULATION"
os.environ["SIMULATION_MODE"] = "true"
os.environ.setdefault("JWT_SECRET_KEY", "demo-ephemeral-signing-key-at-least-32-chars-long")

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pyotp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.enterprise.observability_dr_devsecops as obs_mod  # noqa: E402
import app.enterprise.zero_trust_crypto_privacy as zt_mod  # noqa: E402
import app.forensics.vault_engine as vault_mod  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.security import generate_totp_secret  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.models.iam import User  # noqa: E402

DEMO_PASS = "DemoSynthetic!Password#2026"


def _login(client: TestClient, email: str, totp: str | None = None) -> dict[str, str]:
    payload: dict[str, str] = {"email": email, "password": DEMO_PASS}
    if totp:
        payload["totp_code"] = totp
    r = client.post("/api/v1/auth/login", json=payload)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _execute_scenarios(app, mgr_secret: str) -> dict:
    results: dict[str, dict] = {}
    with TestClient(app) as client:
        admin_h = _login(client, "soc.admin@bankshield.local")
        mgr_h = _login(client, "soc.manager@bankshield.local", totp=pyotp.TOTP(mgr_secret).now())
        l3_h = _login(client, "soc.l3@bankshield.local")
        maker_h = _login(client, "maker@bankshield.local")
        checker_h = _login(client, "checker@bankshield.local")

        # Seed synthetic customer & accounts via real banking APIs
        c_res = client.post(
            "/api/v1/customers",
            headers=maker_h,
            json={
                "full_name": "Arjun Mehta (Synthetic Demo)",
                "email": "arjun.demo@synthetic.local",
                "phone_masked": "+91-98XX-XX1122",
                "pan_masked": "PDEMO1122A",
                "segment": "RETAIL",
            },
        )
        assert c_res.status_code == 201, c_res.text
        cust_id = c_res.json()["id"]

        a1 = client.post(
            "/api/v1/accounts",
            headers=maker_h,
            json={
                "customer_id": cust_id,
                "account_type": "SAVINGS",
                "initial_deposit_paise": 500_000,
            },
        ).json()
        a2 = client.post(
            "/api/v1/accounts",
            headers=maker_h,
            json={
                "customer_id": cust_id,
                "account_type": "SAVINGS",
                "initial_deposit_paise": 100_000,
            },
        ).json()

        # Scenario 4: Maker-Checker Violation (Self-Approval Blocked)
        tx1 = client.post(
            "/api/v1/transactions",
            headers=maker_h,
            json={
                "source_account_id": a1["id"],
                "destination_account_id": a2["id"],
                "channel": "UPI",
                "amount_paise": 25_000,
                "purpose": "Scenario 4 Self-Approval Test",
                "idempotency_key": "demo-scen4-01",
            },
        ).json()
        client.post(f"/api/v1/transactions/{tx1['id']}/submit", headers=maker_h)
        self_app = client.post(
            f"/api/v1/transactions/{tx1['id']}/approve",
            headers=maker_h,
            json={"reason": "Self approval test"},
        )
        assert self_app.status_code == 403
        ok_app = client.post(
            f"/api/v1/transactions/{tx1['id']}/approve",
            headers=checker_h,
            json={"reason": "Independent checker verification"},
        )
        assert ok_app.status_code == 200
        results["scenario_4_maker_checker_violation"] = {
            "self_approval_http": self_app.status_code,
            "checker_approval_http": ok_app.status_code,
        }

        # Scenarios 1, 2, 3, 5, 8: Multi-Domain Event -> SIEM -> Graph -> Incident -> SOAR
        ev_batch = client.post(
            "/api/v1/security-events/ingest/batch",
            headers=admin_h,
            json={
                "source_name": "demo_lifecycle_siem",
                "run_detection": True,
                "events": [
                    {
                        "source_type": "AUTH",
                        "event_category": "AUTHENTICATION",
                        "event_action": "AUTH_LOGIN_SUCCESS",
                        "event_outcome": "SUCCESS",
                        "severity": "HIGH",
                        "customer_id": cust_id,
                        "account_id": a1["id"],
                        "source_ip": "198.51.100.77",
                        "metadata": {"unfamiliar_device": True, "scenario": "SCEN_8"},
                    },
                    {
                        "source_type": "SURICATA_EVE",
                        "event_category": "NETWORK",
                        "event_action": "NETWORK_ALERT",
                        "event_outcome": "DETECTED",
                        "severity": "HIGH",
                        "source_ip": "198.51.100.77",
                        "metadata": {"sig": "ET TROJAN Synthetic Probe"},
                    },
                ],
            },
        )
        assert ev_batch.status_code in (200, 201), ev_batch.text
        assert client.post("/api/v1/siem/process-pending", headers=admin_h).status_code == 200
        assert (
            client.post("/api/v1/graph/sync", headers=admin_h, json={"full_rebuild": False}).status_code
            == 200
        )

        inc = client.post(
            "/api/v1/incidents",
            headers=l3_h,
            json={
                "title": "Scenario 8 Complete Cyber-Fraud Lifecycle Incident",
                "summary": "Correlated ATO + unfamiliar device + high-risk transfer.",
                "category": "MULTI_DOMAIN_CYBER_FRAUD",
                "severity": "CRITICAL",
                "primary_entity_type": "ACCOUNT",
                "primary_entity_id": a1["id"],
                "unified_risk_score": 92.0,
                "risk_confidence": 0.94,
            },
        )
        assert inc.status_code == 201, inc.text
        inc_id = inc.json()["id"]

        # Dual-control SOAR containment with real TOTP step-up
        resp_req = client.post(
            "/api/v1/response/requests",
            headers=l3_h,
            json={
                "incident_id": inc_id,
                "action_type": "RESTRICT_SYNTHETIC_ACCOUNT",
                "target_entity_type": "ACCOUNT",
                "target_entity_id": a1["id"],
                "evidence_refs": ["SIEM-EV-SCEN8"],
                "risk_score": 92.0,
                "confidence": 0.94,
                "justification": "Scenario 8 dual-control containment hold",
            },
        )
        assert resp_req.status_code == 201, resp_req.text
        req_id = resp_req.json()["id"]
        totp_now = pyotp.TOTP(mgr_secret).at(int(time.time()) + 30)
        assert (
            client.post(
                f"/api/v1/response/requests/{req_id}/approve",
                headers=mgr_h,
                json={"mfa_code": totp_now, "comments": "Scenario 8 TOTP approval"},
            ).status_code
            == 200
        )
        exec_r = client.post(f"/api/v1/response/requests/{req_id}/execute", headers=mgr_h)
        assert exec_r.status_code == 200
        assert exec_r.json()["verification_passed"] is True

        # Forensics + AES-256-GCM + Ed25519 Signed Checkpoint + Compliance + Report + DR
        ev = client.post(
            "/api/v1/forensics/evidence",
            headers=l3_h,
            json={
                "incident_id": inc_id,
                "file_name": "scenario8_forensic_bundle.json",
                "evidence_type": "INCIDENT_EVIDENCE",
                "content_text": json.dumps({"incident_id": inc_id, "tx_id": tx1["id"]}),
            },
        ).json()
        assert (
            client.post(
                f"/api/v1/crypto/evidence/{ev['id']}/encrypt", headers=l3_h
            ).status_code
            == 200
        )
        chk = client.post("/api/v1/audit/checkpoints", headers=admin_h).json()
        ver_chk = client.get(
            f"/api/v1/audit/checkpoints/{chk['id']}/verify", headers=l3_h
        ).json()
        assert ver_chk["asymmetric_verified"] is True

        col = client.post("/api/v1/compliance/evidence/collect", headers=admin_h).json()
        assert col["ledger_delta_paise"] == 0

        rpt = client.post(
            "/api/v1/reports/generate",
            headers=l3_h,
            json={
                "incident_id": inc_id,
                "report_type": "EXECUTIVE_SUMMARY",
                "report_format": "PDF",
            },
        )
        assert rpt.status_code in (200, 201)

        dr = client.post("/api/v1/disaster-recovery/drills/full-recovery", headers=mgr_h).json()
        assert dr["passed"] is True
        assert dr["ledger_delta_paise"] == 0

        results["scenario_8_full_lifecycle"] = {
            "incident_id": inc_id,
            "soar_verification_passed": exec_r.json()["verification_passed"],
            "ed25519_checkpoint_verified": ver_chk["asymmetric_verified"],
            "compliance_links_created": col["evidence_links_created"],
            "full_dr_rto_seconds": dr["complete_application_rto_seconds"],
            "ledger_delta_paise": dr["ledger_delta_paise"],
        }
    return results


def run_all_scenarios() -> dict:
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        vault_mod.VAULT_ROOT = tp / "vault"
        zt_mod.ANCHOR_ROOT = tp / "anchors"
        obs_mod.BACKUP_ROOT = tp / "backups"
        obs_mod.DR_ISOLATED_ROOT = tp / "dr_restore"

        db_path = tp / "demo_scenarios.db"
        eng = create_engine(
            f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True
        )
        try:
            Base.metadata.create_all(bind=eng)
            Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False)
            with Sess() as s:
                from app.core.mfa_crypto import encrypt_mfa_secret

                seed_rbac_and_users(s, demo_password=DEMO_PASS)
                mgr = s.execute(
                    select(User).where(User.email == "soc.manager@bankshield.local")
                ).scalar_one()
                mgr_secret = generate_totp_secret()
                mgr.mfa_secret = encrypt_mfa_secret(s, user_id=mgr.id, plaintext_secret=mgr_secret)
                mgr.mfa_enabled = True
                s.commit()

            from app.main import create_app

            app = create_app()

            def _override_db():
                db = Sess()
                try:
                    yield db
                finally:
                    db.close()

            app.dependency_overrides[get_db] = _override_db
            return _execute_scenarios(app, mgr_secret)
        finally:
            eng.dispose()


if __name__ == "__main__":
    summary = run_all_scenarios()
    print(json.dumps(summary, indent=2))
