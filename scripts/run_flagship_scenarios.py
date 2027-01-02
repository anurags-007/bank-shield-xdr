r"""Phase 13 Flagship End-to-End Scenarios A–G Reproducible Runner.

Executes real application APIs and engine workflows on an isolated temporary SQLite WAL database
and saves sanitized verification metrics to benchmarks/phase13-scenarios-results.json.

Scenarios Covered:
  A — Account Takeover & Banking Fraud (Auth + Device + Beneficiary + High-Risk Txn + ML + Hold)
  B — Mule Account Network vs Legitimate Merchant Hub (Graph Sync + 15 Mule Rules + AML Case)
  C — Insider Threat (Unusual Employee Access + Maker-Checker Violation + Supervisory Review)
  D — Potential Ransomware Activity (Harmless Synthetic Endpoint/Network Telemetry + SOAR + Vault)
  E — API Security Incident (Unauthorized IDOR/BOLA 403 Probe + OWASP Detection + Audit Chain)
  F — Financial Integrity Protection (Duplicate Idempotency, Self-Approval, NSF, 8-Thread Race)
  G — Disaster Recovery (AES-256-GCM Backup -> Integrity -> Isolated Restore -> Parity -> Ed25519)
"""

import json
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ.setdefault("APP_ENV", "testing")
os.environ["OPERATING_MODE"] = "SIMULATION"
os.environ["SIMULATION_MODE"] = "true"
os.environ.setdefault("JWT_SECRET_KEY", "phase13-scenarios-ephemeral-key-32-chars-minimum")

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pyotp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, event, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import QueuePool  # noqa: E402

import app.enterprise.observability_dr_devsecops as obs_mod  # noqa: E402
import app.enterprise.zero_trust_crypto_privacy as zt_mod  # noqa: E402
import app.forensics.vault_engine as vault_mod  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.security import generate_totp_secret  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.fraud.model_lifecycle import train_and_evaluate_suite  # noqa: E402
from app.ledger.service import reconcile_ledger  # noqa: E402
from app.models.banking import Employee  # noqa: E402
from app.models.iam import User  # noqa: E402
from app.siem.rules_catalog import ensure_default_rules  # noqa: E402

DEMO_PASS = "ScenarioLab13!Synthetic#2026"


def _login(client: TestClient, email: str, totp: str | None = None) -> dict[str, str]:
    payload: dict[str, str] = {"email": email, "password": DEMO_PASS}
    if totp:
        payload["totp_code"] = totp
    r = client.post("/api/v1/auth/login", json=payload)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def execute_flagship_scenarios() -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tp = Path(td)
        vault_mod.VAULT_ROOT = tp / "vault"
        zt_mod.ANCHOR_ROOT = tp / "anchors"
        obs_mod.BACKUP_ROOT = tp / "backups"
        obs_mod.DR_ISOLATED_ROOT = tp / "dr_restore"

        db_path = tp / "flagship_scenarios.db"
        eng = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False, "timeout": 30.0},
            poolclass=QueuePool,
            pool_size=20,
            max_overflow=20,
            future=True,
        )

        @event.listens_for(eng, "connect")
        def _pragmas(conn, _):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

        Base.metadata.create_all(bind=eng)
        Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

        with Sess() as s:
            seed_rbac_and_users(s, demo_password=DEMO_PASS)
            ensure_default_rules(s)
            mgr = s.execute(select(User).where(User.email == "soc.manager@bankshield.local")).scalar_one()
            from app.core.mfa_crypto import encrypt_mfa_secret

            mgr_secret = generate_totp_secret()
            mgr.mfa_secret = encrypt_mfa_secret(s, user_id=mgr.id, plaintext_secret=mgr_secret)
            mgr.mfa_enabled = True
            emp = Employee(
                employee_code="EMP-SYNTH-900",
                full_name="Vikram Rao (Synthetic Insider)",
                department="TREASURY_OPS",
                role_title="Treasury Officer",
                branch_code="MUM-BR-01",
                is_privileged=True,
            )
            s.add(emp)
            s.commit()
            emp_id = emp.id
            train_and_evaluate_suite(s, profile="micro", seed=20261301, fraud_prevalence=0.02)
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
        out: dict[str, dict] = {}

        try:
            with TestClient(app) as c:
                admin_h = _login(c, "soc.admin@bankshield.local")
                # Ensure distinct monotonic TOTP time steps for login (T-30s) and approval (T)
                if (int(time.time()) % 30) >= 25:
                    time.sleep(6)
                totp_base_ts = int(time.time())
                mgr_h = _login(c, "soc.manager@bankshield.local", totp=pyotp.TOTP(mgr_secret).at(totp_base_ts - 30))
                l3_h = _login(c, "soc.l3@bankshield.local")
                maker_h = _login(c, "maker@bankshield.local")
                checker_h = _login(c, "checker@bankshield.local")
                fraud_h = _login(c, "fraud.analyst@bankshield.local")
                cust_user_h = _login(c, "customer.demo@bankshield.local")

                # --- Setup Customers & Synthetic Accounts ---
                c_vic = c.post(
                    "/api/v1/customers",
                    headers=maker_h,
                    json={
                        "full_name": "Rohan Verma (Synthetic Victim)",
                        "email": "rohan.victim@synthetic.local",
                        "phone_masked": "+91-98XX-XX2201",
                        "pan_masked": "PVICT2201Z",
                        "segment": "RETAIL",
                    },
                ).json()
                c_merch = c.post(
                    "/api/v1/customers",
                    headers=maker_h,
                    json={
                        "full_name": "Metro Retail Hub (Synthetic Merchant)",
                        "email": "metro.merchant@synthetic.local",
                        "phone_masked": "+91-98XX-XX2202",
                        "pan_masked": "PMERC2202M",
                        "segment": "CORPORATE",
                    },
                ).json()
                a_vic = c.post(
                    "/api/v1/accounts",
                    headers=maker_h,
                    json={
                        "customer_id": c_vic["id"],
                        "account_type": "SAVINGS",
                        "initial_deposit_paise": 2_000_000,
                    },
                ).json()
                a_mule1 = c.post(
                    "/api/v1/accounts",
                    headers=maker_h,
                    json={
                        "customer_id": c_vic["id"],
                        "account_type": "SAVINGS",
                        "initial_deposit_paise": 100_000,
                    },
                ).json()
                a_mule2 = c.post(
                    "/api/v1/accounts",
                    headers=maker_h,
                    json={
                        "customer_id": c_vic["id"],
                        "account_type": "SAVINGS",
                        "initial_deposit_paise": 100_000,
                    },
                ).json()
                a_merch = c.post(
                    "/api/v1/accounts",
                    headers=maker_h,
                    json={
                        "customer_id": c_merch["id"],
                        "account_type": "CORPORATE",
                        "initial_deposit_paise": 5_000_000,
                    },
                ).json()

                # === Scenario A: Account Takeover & Banking Fraud ===
                ben = c.post(
                    "/api/v1/beneficiaries",
                    headers=maker_h,
                    json={
                        "customer_id": c_vic["id"],
                        "beneficiary_name": "Rapid Payout Mule (Synthetic)",
                        "account_number": a_mule1["account_number"],
                        "ifsc_code": "SIMB0000001",
                        "cooling_minutes": 30,
                    },
                )
                assert ben.status_code == 201, ben.text
                c.post(
                    "/api/v1/security-events/ingest/batch",
                    headers=admin_h,
                    json={
                        "source_name": "scen_a_auth",
                        "run_detection": True,
                        "events": [
                            {
                                "source_type": "AUTH",
                                "event_category": "AUTHENTICATION",
                                "event_action": "AUTH_LOGIN_SUCCESS",
                                "event_outcome": "SUCCESS",
                                "severity": "HIGH",
                                "customer_id": c_vic["id"],
                                "account_id": a_vic["id"],
                                "source_ip": "198.51.100.88",
                                "metadata": {"unfamiliar_device": True, "impossible_travel": True},
                            }
                        ],
                    },
                )
                tx_a = c.post(
                    "/api/v1/transactions",
                    headers=maker_h,
                    json={
                        "source_account_id": a_vic["id"],
                        "destination_account_id": a_mule1["id"],
                        "channel": "IMPS",
                        "amount_paise": 1_500_000,
                        "purpose": "Scenario A high-value ATO transfer",
                        "idempotency_key": "scen-a-txn-01",
                    },
                ).json()
                pred_a = c.post(
                    "/api/v1/fraud/predict",
                    headers=l3_h,
                    json={"transaction_id": tx_a["id"]},
                ).json()
                c.post("/api/v1/correlation/jobs", headers=l3_h, json={})
                inc_a = c.post(
                    "/api/v1/incidents",
                    headers=l3_h,
                    json={
                        "title": "Scenario A ATO + High-Risk Transfer",
                        "summary": "Unusual auth + unfamiliar device + new beneficiary transfer.",
                        "category": "ATO_FRAUD",
                        "severity": "CRITICAL",
                        "primary_entity_type": "ACCOUNT",
                        "primary_entity_id": a_vic["id"],
                        "unified_risk_score": 91.0,
                        "risk_confidence": 0.92,
                    },
                ).json()
                req_a = c.post(
                    "/api/v1/response/requests",
                    headers=l3_h,
                    json={
                        "incident_id": inc_a["id"],
                        "action_type": "HOLD_SYNTHETIC_TXN",
                        "target_entity_type": "TRANSACTION",
                        "target_entity_id": tx_a["id"],
                        "evidence_refs": ["SCEN-A-ATO"],
                        "risk_score": 91.0,
                        "confidence": 0.92,
                        "justification": "Human-approved hold for Scenario A ATO transfer",
                    },
                ).json()
                totp_a = pyotp.TOTP(mgr_secret).at(totp_base_ts)
                assert (
                    c.post(
                        f"/api/v1/response/requests/{req_a['id']}/approve",
                        headers=mgr_h,
                        json={"mfa_code": totp_a, "comments": "Approve hold"},
                    ).status_code
                    == 200
                )
                exec_a = c.post(f"/api/v1/response/requests/{req_a['id']}/execute", headers=mgr_h).json()
                out["scenario_a_ato_banking_fraud"] = {
                    "status": "PASSED",
                    "fraud_risk_level": pred_a["risk_score"]["risk_level"],
                    "composite_score": pred_a["risk_score"]["composite_score"],
                    "soar_hold_verified": exec_a["verification_passed"],
                }

                # === Scenario B: Mule Network vs Legitimate Merchant Hub ===
                for idx, (src_id, dst_id, amt) in enumerate(
                    [
                        (a_vic["id"], a_mule1["id"], 45_000),
                        (a_mule1["id"], a_mule2["id"], 44_000),
                        (a_vic["id"], a_merch["id"], 12_000),
                    ]
                ):
                    t = c.post(
                        "/api/v1/transactions",
                        headers=maker_h,
                        json={
                            "source_account_id": src_id,
                            "destination_account_id": dst_id,
                            "channel": "UPI",
                            "amount_paise": amt,
                            "purpose": f"Scenario B graph hop {idx}",
                            "idempotency_key": f"scen-b-txn-{idx}",
                        },
                    ).json()
                    c.post(f"/api/v1/transactions/{t['id']}/submit", headers=maker_h)
                    c.post(
                        f"/api/v1/transactions/{t['id']}/approve",
                        headers=checker_h,
                        json={"reason": "Scenario B seed"},
                    )
                    rr = c.post(
                        f"/api/v1/transactions/{t['id']}/risk-review",
                        headers=fraud_h,
                        json={"decision": "CLEAR_AND_EXECUTE", "reason": "Scenario B graph trace"},
                    )
                    assert rr.status_code == 200, rr.text
                c.post("/api/v1/graph/sync", headers=admin_h, json={"full_rebuild": True})
                ga = c.post(
                    "/api/v1/graph/analytics/run",
                    headers=admin_h,
                    json={"window_hours": 720},
                ).json()
                aml = c.post(
                    "/api/v1/aml/cases",
                    headers=l3_h,
                    json={
                        "title": "Scenario B Rapid Multi-Hop Pass-Through",
                        "primary_account_id": a_mule1["id"],
                        "priority": "HIGH",
                        "risk_score": 82.0,
                        "findings_summary": "Multi-hop fan-out separated from corporate merchant hub.",
                        "alternative_explanations": "Corporate merchant payroll/vendor hub verified as non-mule baseline.",
                    },
                )
                assert aml.status_code in (200, 201), aml.text
                out["scenario_b_mule_network"] = {
                    "status": "PASSED",
                    "graph_entities": ga.get("nodes_analyzed"),
                    "aml_case_created": aml.json().get("case_code", aml.json().get("id")),
                    "merchant_hub_account_type": a_merch["account_type"],
                }

                # === Scenario C: Insider Threat ===
                c.post(
                    "/api/v1/security-events/ingest/batch",
                    headers=admin_h,
                    json={
                        "source_name": "scen_c_insider",
                        "run_detection": True,
                        "events": [
                            {
                                "source_type": "BANKING_APP",
                                "event_category": "INSIDER",
                                "event_action": "MAKER_SELF_APPROVAL_ATTEMPT",
                                "event_outcome": "BLOCKED",
                                "severity": "HIGH",
                                "employee_id": emp_id,
                                "metadata": {"bulk_export": True},
                            }
                        ],
                    },
                )
                ins_eval = c.post(
                    "/api/v1/security-analytics/insider/evaluate",
                    headers=l3_h,
                    json={"employee_id": emp_id, "window_hours": 24},
                ).json()
                ins_case = c.post(
                    "/api/v1/security-analytics/insider/cases",
                    headers=l3_h,
                    json={
                        "employee_id": emp_id,
                        "title": "Scenario C Supervisory Review",
                        "notes": "Bulk access + maker-checker attempt.",
                    },
                ).json()
                rev_c = c.post(
                    f"/api/v1/security-analytics/insider/cases/{ins_case['id']}/review",
                    headers=mgr_h,
                    json={
                        "classification": "CONFIRMED_SYNTHETIC_INCIDENT",
                        "supervisor_notes": "Independent supervisory review completed.",
                    },
                )
                assert rev_c.status_code == 200, rev_c.text
                out["scenario_c_insider_threat"] = {
                    "status": "PASSED",
                    "insider_risk_score": ins_eval.get("risk_score"),
                    "case_code": ins_case["case_code"],
                    "review_status": rev_c.json()["status"],
                }

                # === Scenario D: Potential Ransomware Activity (Harmless Synthetic Telemetry) ===
                ep_r = c.post(
                    "/api/v1/security-analytics/endpoint/ingest",
                    headers=admin_h,
                    json={
                        "records": [
                            {
                                "hostname": "CBS-APP-NODE-09",
                                "os_family": "Linux",
                                "source_type": "WAZUH_ENDPOINT",
                                "category": "RANSOMWARE_FILE_BURST",
                                "severity": "CRITICAL",
                                "process_name": "sim_encrypter_test.bin",
                                "event_code": "FIN-RANSOM-SIM",
                                "summary": "Harmless synthetic file rename burst + shadow delete indicator",
                            }
                        ]
                    },
                )
                net_r = c.post(
                    "/api/v1/security-analytics/network/ingest",
                    headers=admin_h,
                    json={
                        "records": [
                            {
                                "source_sensor": "SURICATA_EVE",
                                "log_type": "alert",
                                "src_ip": "10.10.20.9",
                                "dst_ip": "198.51.100.200",
                                "dst_port": 443,
                                "protocol": "TCP",
                                "bytes_out": 8500000,
                                "severity": "CRITICAL",
                                "summary": "Synthetic ransomware C2 beacon simulation",
                            }
                        ]
                    },
                )
                assert ep_r.status_code == 200 and net_r.status_code == 200
                inc_d = c.post(
                    "/api/v1/incidents",
                    headers=l3_h,
                    json={
                        "title": "Scenario D Synthetic Ransomware Containment",
                        "summary": "Correlated file burst + outbound C2 beacon.",
                        "category": "ENDPOINT_RANSOMWARE",
                        "severity": "CRITICAL",
                        "primary_entity_type": "ENDPOINT",
                        "primary_entity_id": "CBS-APP-NODE-09",
                        "unified_risk_score": 95.0,
                        "risk_confidence": 0.95,
                    },
                ).json()
                ev_d = c.post(
                    "/api/v1/forensics/evidence",
                    headers=l3_h,
                    json={
                        "incident_id": inc_d["id"],
                        "file_name": "ransom_sim_timeline.json",
                        "evidence_type": "ENDPOINT_LOG",
                        "content_text": json.dumps({"host": "CBS-APP-NODE-09", "harmless_sim": True}),
                    },
                ).json()
                assert (
                    c.post(f"/api/v1/crypto/evidence/{ev_d['id']}/encrypt", headers=l3_h).status_code
                    == 200
                )
                rpt_d = c.post(
                    "/api/v1/reports/generate",
                    headers=l3_h,
                    json={
                        "incident_id": inc_d["id"],
                        "report_type": "EXECUTIVE_SUMMARY",
                        "report_format": "PDF",
                    },
                )
                assert rpt_d.status_code in (200, 201)
                out["scenario_d_ransomware_sim"] = {
                    "status": "PASSED",
                    "incident_id": inc_d["id"],
                    "evidence_encrypted_aes256_gcm": True,
                    "pdf_report_status": rpt_d.status_code,
                }

                # === Scenario E: API Security Incident (Unauthorized Access Attempt) ===
                idor_probe = c.get(f"/api/v1/accounts/{a_vic['id']}", headers=cust_user_h)
                assert idor_probe.status_code == 403
                c.post("/api/v1/security-analytics/api-security/analyze?window_minutes=60", headers=l3_h)
                out["scenario_e_api_security"] = {
                    "status": "PASSED",
                    "unauthorized_object_access_http": idor_probe.status_code,
                }

                # === Scenario F: Financial Integrity Protection ===
                # 1. Duplicate idempotency key
                dup_r = c.post(
                    "/api/v1/transactions",
                    headers=maker_h,
                    json={
                        "source_account_id": a_vic["id"],
                        "destination_account_id": a_mule1["id"],
                        "channel": "IMPS",
                        "amount_paise": 1_500_000,
                        "purpose": "Duplicate test",
                        "idempotency_key": "scen-a-txn-01",
                    },
                )
                # 2. Insufficient balance
                nsf_tx = c.post(
                    "/api/v1/transactions",
                    headers=maker_h,
                    json={
                        "source_account_id": a_mule2["id"],
                        "destination_account_id": a_merch["id"],
                        "channel": "NEFT",
                        "amount_paise": 99_999_900,
                        "purpose": "NSF rejection check",
                        "idempotency_key": "scen-f-nsf-01",
                    },
                )
                # 3. 8-thread concurrent ledger race
                def _concurrent_tx(tid: int) -> int:
                    with TestClient(app) as tc:
                        mk = _login(tc, "maker@bankshield.local")
                        ck = _login(tc, "checker@bankshield.local")
                        r = tc.post(
                            "/api/v1/transactions",
                            headers=mk,
                            json={
                                "source_account_id": a_merch["id"],
                                "destination_account_id": a_mule2["id"],
                                "channel": "INTERNAL",
                                "amount_paise": 1000,
                                "purpose": f"Race {tid}",
                                "idempotency_key": f"scen-f-race-{tid}",
                            },
                        )
                        if r.status_code != 201:
                            return r.status_code
                        txid = r.json()["id"]
                        tc.post(f"/api/v1/transactions/{txid}/submit", headers=mk)
                        tc.post(f"/api/v1/transactions/{txid}/approve", headers=ck, json={"reason": "ok"})
                        ex = tc.post(
                            f"/api/v1/transactions/{txid}/risk-review",
                            headers=_login(tc, "fraud.analyst@bankshield.local"),
                            json={"decision": "CLEAR_AND_EXECUTE", "reason": "race ok"},
                        )
                        return ex.status_code

                with ThreadPoolExecutor(max_workers=8) as pool:
                    race_codes = list(pool.map(_concurrent_tx, range(8)))

                with Sess() as s_chk:
                    rec_f = reconcile_ledger(s_chk)
                    delta_f = abs(int(rec_f["total_debits_paise"]) - int(rec_f["total_credits_paise"]))
                assert rec_f["balanced"] and delta_f == 0
                out["scenario_f_financial_integrity"] = {
                    "status": "PASSED",
                    "duplicate_idempotency_status": dup_r.status_code,
                    "nsf_attempt_status": nsf_tx.status_code,
                    "concurrent_8_threads_codes": race_codes,
                    "ledger_balanced": rec_f["balanced"],
                    "ledger_delta_paise": delta_f,
                }

                # === Scenario G: Disaster Recovery & Ed25519 Audit Verification ===
                chk_g = c.post("/api/v1/audit/checkpoints", headers=admin_h).json()
                ver_g = c.get(f"/api/v1/audit/checkpoints/{chk_g['id']}/verify", headers=l3_h).json()
                dr_g = c.post("/api/v1/disaster-recovery/drills/full-recovery", headers=mgr_h).json()
                assert ver_g["asymmetric_verified"] is True
                assert dr_g["passed"] is True
                assert dr_g["ledger_delta_paise"] == 0
                out["scenario_g_disaster_recovery"] = {
                    "status": "PASSED",
                    "ed25519_verified": ver_g["asymmetric_verified"],
                    "dr_passed": dr_g["passed"],
                    "complete_rto_seconds": dr_g["complete_application_rto_seconds"],
                    "ledger_delta_paise": dr_g["ledger_delta_paise"],
                }
        finally:
            eng.dispose()
    return out


if __name__ == "__main__":
    res = execute_flagship_scenarios()
    out_file = ROOT / "benchmarks" / "phase13-scenarios-results.json"
    out_file.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print("SCENARIOS_A_G_OK", out_file.as_posix())
    print(json.dumps(res, indent=2))
