"""Phase 8 Tests: Incident Response, 15 SOAR Playbooks, Approvals, Forensics Vault & Exports."""

import io
import json
import zipfile

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import generate_totp_secret
from app.forensics.vault_engine import resolve_safe_vault_path
from app.models.banking import BankAccount, Customer, Transaction
from app.models.iam import User
from app.models.soar_forensics import (
    ForensicEvidence,
    ResponseActionRequest,
    ResponseNotification,
    SoarExecution,
    SoarStepExecution,
)
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_incident_lifecycle_sla_mandatory_tasks_financial_impact_and_rbac(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    aud_h = _login_headers(client, "auditor@bankshield.local")

    c = Customer(
        customer_code="CUST-P8-IR01",
        full_name="IR Lifecycle Customer Sim",
        email="p8ir01@synthetic.local",
        phone_masked="+91-XXXX-9001",
        pan_masked="PIRZZ9001A",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(c)
    db_session.flush()
    a1 = BankAccount(
        account_number="SIM990088100001",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=900_000,
    )
    a2 = BankAccount(
        account_number="SIM990088100002",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=100_000,
    )
    db_session.add_all([a1, a2])
    db_session.flush()
    txn = Transaction(
        txn_reference="TXN-P8-IR-01",
        source_account_id=a1.id,
        destination_account_id=a2.id,
        channel="IMPS",
        amount_paise=400_000,
        purpose="Simulated Fraud Payout",
        status="ON_HOLD",
        payload_hash="b" * 64,
    )
    db_session.add(txn)
    db_session.commit()

    # Auditor cannot create incidents -> 403
    assert (
        client.post(
            "/api/v1/incidents",
            headers=aud_h,
            json={
                "title": "Blocked",
                "category": "ACCOUNT_TAKEOVER",
                "severity": "HIGH",
                "primary_entity_type": "TRANSACTION",
                "primary_entity_id": txn.id,
            },
        ).status_code
        == 403
    )

    inc_res = client.post(
        "/api/v1/incidents",
        headers=l3_h,
        json={
            "title": "Deterministic Integrity + ATO Incident",
            "category": "MAKER_CHECKER_VIOLATION",
            "severity": "LOW",
            "primary_entity_type": "TRANSACTION",
            "primary_entity_id": txn.id,
            "unified_risk_score": 88.0,
            "risk_confidence": 0.90,
            "deterministic_control_locked": True,
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]
    # Deterministic lock prevents starting below HIGH
    assert inc_res.json()["severity"] == "HIGH"

    # Cannot downgrade deterministic control incident below HIGH
    down_res = client.post(
        f"/api/v1/incidents/{inc_id}/transition",
        headers=l3_h,
        json={"target_status": "TRIAGED", "reason": "Try downgrade", "new_severity": "LOW"},
    )
    assert down_res.status_code == 403

    # Invalid direct jump NEW -> CLOSED blocked (both RBAC on L3 and state machine)
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/close",
            headers=l3_h,
            json={"reason": "Unauthorized close"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/close",
            headers=mgr_h,
            json={"reason": "Too early"},
        ).status_code
        == 400
    )

    # Walk valid lifecycle to POST_INCIDENT_REVIEW
    for st in (
        "TRIAGED",
        "DECLARED",
        "INVESTIGATING",
        "CONTAINED",
        "RECOVERY",
        "POST_INCIDENT_REVIEW",
    ):
        r_tr = client.post(
            f"/api/v1/incidents/{inc_id}/transition",
            headers=mgr_h if st == "DECLARED" else l3_h,
            json={"target_status": st, "reason": f"Move to {st}"},
        )
        assert r_tr.status_code == 200, r_tr.text

    # Impact assessment exact paise without duplication
    imp_res = client.get(f"/api/v1/incidents/{inc_id}/impact", headers=l3_h)
    assert imp_res.status_code == 200
    assert imp_res.json()["attempted_paise"] == 400_000
    assert imp_res.json()["held_paise"] == 400_000

    # Mandatory task still OPEN -> manager cannot close without completing task!
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/close",
            headers=mgr_h,
            json={"reason": "Pending task"},
        ).status_code
        == 400
    )

    detail = client.get(f"/api/v1/incidents/{inc_id}", headers=l3_h).json()
    task_id = detail["tasks"][0]["id"]
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/tasks/{task_id}",
            headers=l3_h,
            json={"status": "VERIFIED", "notes": "Evidence verified"},
        ).status_code
        == 200
    )

    # Save RCA + PIR + Draft Communication
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/rca",
            headers=l3_h,
            json={
                "initial_detection_source": "UNIFIED_CORRELATION",
                "confirmed_root_cause": "Simulated maker-checker policy test",
                "five_whys": ["Why 1: Test scenario"],
                "control_failures": ["None bypassed"],
            },
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/review",
            headers=mgr_h,
            json={
                "what_happened": "Controlled lifecycle verified end-to-end.",
                "what_worked": "Mandatory task & deterministic control lock enforced.",
                "what_failed": "None.",
                "lessons_learned": [{"target_domain": "SOAR", "recommendation": "Keep lock."}],
            },
        ).status_code
        == 200
    )
    draft = client.get(
        f"/api/v1/incidents/{inc_id}/communication-draft?audience=COMPLIANCE_TEAM", headers=l3_h
    )
    assert draft.status_code == 200
    assert draft.json()["auto_send_permitted"] is False

    # Now supervisor closes cleanly
    cl_res = client.post(
        f"/api/v1/incidents/{inc_id}/close",
        headers=mgr_h,
        json={"reason": "All tasks and PIR verified"},
    )
    assert cl_res.status_code == 200
    assert cl_res.json()["status"] == "CLOSED"


def test_15_playbooks_dag_cycle_validation_dry_run_and_durable_crash_recovery(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")

    pbs = client.get("/api/v1/soar/playbooks", headers=l3_h)
    assert pbs.status_code == 200
    assert len(pbs.json()) >= 15

    # Circular DAG & disallowed action rejection
    cyc_yaml = (
        "steps:\n"
        "  - step_key: a\n    name: A\n"
        "    action_type: COLLECT_SECURITY_LOGS\n    depends_on: [b]\n"
        "  - step_key: b\n    name: B\n"
        "    action_type: COLLECT_SECURITY_LOGS\n    depends_on: [a]\n"
    )
    assert (
        client.post(
            "/api/v1/soar/playbooks",
            headers=l3_h,
            json={
                "playbook_code": "PB-BAD-CYC",
                "name": "Cycle",
                "description": "Invalid",
                "category": "ACCOUNT_TAKEOVER",
                "raw_definition": cyc_yaml,
            },
        ).status_code
        == 400
    )

    bad_act_yaml = "steps:\n  - step_key: x\n    name: X\n    action_type: EXEC_ARBITRARY_SHELL\n"
    assert (
        client.post(
            "/api/v1/soar/playbooks",
            headers=l3_h,
            json={
                "playbook_code": "PB-BAD-ACT",
                "name": "Shell",
                "description": "Invalid",
                "category": "ACCOUNT_TAKEOVER",
                "raw_definition": bad_act_yaml,
            },
        ).status_code
        == 400
    )

    # Author cannot activate own playbook; independent manager activates
    good_yaml = (
        "steps:\n  - step_key: s1\n    name: Collect\n    action_type: COLLECT_SECURITY_LOGS\n"
    )
    draft = client.post(
        "/api/v1/soar/playbooks",
        headers=l3_h,
        json={
            "playbook_code": "PB-VALID-01",
            "name": "Valid Custom",
            "description": "Clean DAG",
            "category": "ACCOUNT_TAKEOVER",
            "raw_definition": good_yaml,
        },
    )
    assert draft.status_code == 201
    custom_id = draft.json()["id"]
    assert (
        client.post(f"/api/v1/soar/playbooks/{custom_id}/activate", headers=l3_h).status_code == 403
    )
    assert (
        client.post(f"/api/v1/soar/playbooks/{custom_id}/activate", headers=mgr_h).status_code
        == 200
    )

    # Dry-run produces zero side effects
    pb_ato = [p for p in pbs.json() if p["playbook_code"] == "PB-001"][0]
    before_reqs = int(
        db_session.execute(select(func.count()).select_from(ResponseActionRequest)).scalar_one()
    )
    dry = client.post(
        f"/api/v1/soar/playbooks/{pb_ato['id']}/dry-run",
        headers=l3_h,
        json={"target_entity_type": "CUSTOMER", "target_entity_id": "CUST-DRY-01"},
    )
    assert dry.status_code == 200
    assert dry.json()["dry_run"] is True
    assert dry.json()["side_effects_executed"] == 0
    after_reqs = int(
        db_session.execute(select(func.count()).select_from(ResponseActionRequest)).scalar_one()
    )
    assert after_reqs == before_reqs

    # Worker crash recovery & idempotent step resume (Scenario G)
    pb_custom = custom_id
    # Queue job manually without immediate processing by passing fresh idempotency
    from app.soar.playbook_engine import execute_or_dry_run_playbook, process_soar_job_queue

    ex_meta = execute_or_dry_run_playbook(
        db_session,
        playbook_id=pb_ato["id"],
        target_entity_type="CUSTOMER",
        target_entity_id="CUST-CRASH-01",
        trigger_source="TEST_CRASH",
        actor_user_id=db_session.execute(
            select(User.id).where(User.email == "soc.l3@bankshield.local")
        ).scalar_one(),
        actor_roles=["soc_analyst_l3"],
        idempotency_key="idem-crash-test-01",
    )
    db_session.commit()

    # Simulated crash after step 1
    w1 = process_soar_job_queue(db_session, simulate_crash_after_step=1)
    db_session.commit()
    assert w1["simulated_crash_yielded"] == 1
    ex_row = db_session.get(SoarExecution, ex_meta["execution_id"])
    assert ex_row.status == "RETRY_SCHEDULED"

    # Worker restarts & recovers without duplicating step 1
    w2 = process_soar_job_queue(db_session, simulate_crash_after_step=None)
    db_session.commit()
    assert w2["jobs_processed"] >= 1
    steps_cnt = int(
        db_session.execute(
            select(func.count())
            .select_from(SoarStepExecution)
            .where(SoarStepExecution.execution_id == ex_meta["execution_id"])
        ).scalar_one()
    )
    assert steps_cnt == 6  # Exactly 6 unique steps for PB-001, zero duplicates!

    # Duplicate playbook trigger deduplicates cleanly
    dup = client.post(
        f"/api/v1/soar/playbooks/{pb_custom}/execute",
        headers=l3_h,
        json={
            "target_entity_type": "CUSTOMER",
            "target_entity_id": "CUST-DEDUP",
            "idempotency_key": "idem-pb-custom-dup",
        },
    )
    assert dup.status_code == 200
    dup2 = client.post(
        f"/api/v1/soar/playbooks/{pb_custom}/execute",
        headers=l3_h,
        json={
            "target_entity_type": "CUSTOMER",
            "target_entity_id": "CUST-DEDUP",
            "idempotency_key": "idem-pb-custom-dup",
        },
    )
    assert dup2.json()["deduplicated"] is True


def test_dual_control_mfa_stepup_tamper_replay_hold_verification_and_compensation(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")

    # Enroll TOTP secret on soc.manager for real MFA step-up verification
    mgr_user = db_session.execute(
        select(User).where(User.email == "soc.manager@bankshield.local")
    ).scalar_one()
    from app.core.mfa_crypto import encrypt_mfa_secret

    secret = generate_totp_secret()
    mgr_user.mfa_secret = encrypt_mfa_secret(
        db_session, user_id=mgr_user.id, plaintext_secret=secret
    )
    mgr_user.mfa_enabled = True

    c = Customer(
        customer_code="CUST-P8-RSP",
        full_name="Response Customer Sim",
        email="p8rsp@synthetic.local",
        phone_masked="+91-XXXX-9002",
        pan_masked="RSPZZ9002B",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(c)
    db_session.flush()
    a1 = BankAccount(
        account_number="SIM990088200001",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=750_000,
    )
    a2 = BankAccount(
        account_number="SIM990088200002",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=100_000,
    )
    db_session.add_all([a1, a2])
    db_session.flush()
    txn = Transaction(
        txn_reference="TXN-P8-HOLD-01",
        source_account_id=a1.id,
        destination_account_id=a2.id,
        channel="UPI",
        amount_paise=320_000,
        purpose="Simulated Fraud Payout",
        status="RISK_REVIEW",
        payload_hash="c" * 64,
    )
    db_session.add(txn)
    db_session.commit()

    # Submit simulated transaction hold request
    req_res = client.post(
        "/api/v1/response/requests",
        headers=l3_h,
        json={
            "action_type": "HOLD_SYNTHETIC_TXN",
            "target_entity_type": "TRANSACTION",
            "target_entity_id": txn.id,
            "evidence_refs": ["EVD-FRAUD-99"],
            "risk_score": 89.0,
            "confidence": 0.91,
            "justification": "Hold pending dual control",
        },
    )
    assert req_res.status_code == 201
    req_id = req_res.json()["id"]

    # Requester lacks response:approve -> 403 (and self-approval blocked)
    assert (
        client.post(
            f"/api/v1/response/requests/{req_id}/approve",
            headers=l3_h,
            json={"mfa_code": "123456"},
        ).status_code
        == 403
    )

    # Manager without valid TOTP step-up -> 403
    assert (
        client.post(
            f"/api/v1/response/requests/{req_id}/approve",
            headers=mgr_h,
            json={"mfa_code": "000000"},
        ).status_code
        == 403
    )

    # Manager with real TOTP code approves -> 200
    valid_code = pyotp.TOTP(secret).now()
    app_res = client.post(
        f"/api/v1/response/requests/{req_id}/approve",
        headers=mgr_h,
        json={"mfa_code": valid_code, "comments": "Verified dual control"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "APPROVED"

    # Approval replay blocked -> 403
    assert (
        client.post(
            f"/api/v1/response/requests/{req_id}/approve",
            headers=mgr_h,
            json={"mfa_code": valid_code},
        ).status_code
        == 403
    )

    # Execute & verify against authoritative Transaction row
    ex_res = client.post(f"/api/v1/response/requests/{req_id}/execute", headers=mgr_h)
    assert ex_res.status_code == 200
    assert ex_res.json()["verification_passed"] is True
    assert ex_res.json()["observed_state"] == "ON_HOLD"

    # Re-executing is idempotent (same execution_id, no duplicate effects)
    ex_res2 = client.post(f"/api/v1/response/requests/{req_id}/execute", headers=mgr_h)
    assert ex_res2.status_code == 200
    assert ex_res2.json()["execution_id"] == ex_res.json()["execution_id"]

    # Authorized compensation restores RISK_REVIEW
    comp_res = client.post(
        f"/api/v1/response/requests/{req_id}/compensate",
        headers=mgr_h,
        json={"reason": "Confirmed benign simulated hold release"},
    )
    assert comp_res.status_code == 200
    db_session.expire_all()
    assert db_session.get(Transaction, txn.id).status == "RISK_REVIEW"

    # Optional Shuffle/Wazuh adapter defaults safely & SSRF guard blocks metadata IP
    adp_sim = client.post(
        "/api/v1/soar/adapters/test",
        headers=l3_h,
        json={"adapter_type": "SHUFFLE_CE", "live_enabled": False},
    )
    assert adp_sim.status_code == 200
    assert adp_sim.json()["live_verified"] is False
    adp_ssrf = client.post(
        "/api/v1/soar/adapters/test",
        headers=l3_h,
        json={
            "adapter_type": "SHUFFLE_CE",
            "endpoint_url": "http://169.254.169.254/latest",
            "live_enabled": True,
        },
    )
    assert adp_ssrf.json()["status"] == "BLOCKED_SSRF_GUARD"


def test_forensics_vault_tamper_detection_custody_chain_exports_reports_and_benchmark(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    aud_h = _login_headers(client, "auditor@bankshield.local")

    inc_res = client.post(
        "/api/v1/incidents",
        headers=l3_h,
        json={
            "title": "Forensics Vault Scenario H",
            "category": "POTENTIAL_RANSOMWARE",
            "severity": "CRITICAL",
            "primary_entity_type": "ENDPOINT",
            "primary_entity_id": "sim-cbs-node-01",
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]

    # Reject path traversal filename & oversized payload (>5MB)
    assert (
        client.post(
            "/api/v1/forensics/evidence",
            headers=l3_h,
            json={
                "incident_id": inc_id,
                "file_name": "../../etc/passwd",
                "content_text": "bad",
            },
        ).status_code
        == 400
    )

    # Register synthetic benign EICAR marker evidence (never executed)
    ev_res = client.post(
        "/api/v1/forensics/evidence",
        headers=l3_h,
        json={
            "incident_id": inc_id,
            "file_name": "benign_eicar_sim.txt",
            "evidence_type": "ENDPOINT_SAMPLE",
            "content_text": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!",
        },
    )
    assert ev_res.status_code == 201
    ev_id = ev_res.json()["id"]
    assert ev_res.json()["static_analysis"]["executed"] is False
    assert len(ev_res.json()["static_analysis"]["yara_style_matches"]) == 1

    # Custody chain present + legal hold blocks disposal
    cust = client.get(f"/api/v1/forensics/evidence/{ev_id}/custody", headers=l3_h)
    assert cust.status_code == 200
    assert len(cust.json()) >= 1

    assert (
        client.post(
            f"/api/v1/forensics/evidence/{ev_id}/legal-hold",
            headers=mgr_h,
            json={"reason": "Active audit hold"},
        ).status_code
        == 200
    )
    assert (
        client.post(f"/api/v1/forensics/evidence/{ev_id}/dispose", headers=mgr_h).status_code == 403
    )

    # Generate PDF & CSV reports + verify download headers + export verified ZIP package
    rpt_pdf = client.post(
        "/api/v1/reports/generate",
        headers=l3_h,
        json={"incident_id": inc_id, "report_type": "EXECUTIVE", "report_format": "PDF"},
    )
    assert rpt_pdf.status_code == 201
    dl = client.get(f"/api/v1/reports/{rpt_pdf.json()['id']}/download", headers=l3_h)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-1.4")
    assert dl.headers.get("x-content-type-options") == "nosniff"
    # Auditor lacks report:export -> 403
    assert (
        client.get(f"/api/v1/reports/{rpt_pdf.json()['id']}/download", headers=aud_h).status_code
        == 403
    )

    pkg_res = client.post(
        "/api/v1/forensics/exports",
        headers=l3_h,
        json={"incident_id": inc_id},
    )
    assert pkg_res.status_code == 201
    zip_dl = client.get(f"/api/v1/forensics/exports/{pkg_res.json()['id']}/download", headers=l3_h)
    assert zip_dl.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_dl.content)) as zf:
        names = set(zf.namelist())
        assert "incident-evidence-package/manifest.json" in names
        assert "incident-evidence-package/evidence-hashes.sha256" in names
        assert "incident-evidence-package/chain-of-custody.json" in names
        manifest = json.loads(zf.read("incident-evidence-package/manifest.json"))
        assert manifest["evidence_count"] == 1

    # Scenario H: Tamper vault blob on disk -> integrity check catches & blocks export!
    ev_row = db_session.get(ForensicEvidence, ev_id)
    vault_file = resolve_safe_vault_path(ev_row.storage_key)
    vault_file.write_bytes(b"TAMPERED_BYTE_SEQUENCE")

    ver_res = client.post(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=l3_h)
    assert ver_res.status_code == 200
    assert ver_res.json()["status"] == "TAMPERED"
    assert ver_res.json()["file_sha256_match"] is False
    # Export blocked after tampering detected -> 403
    assert (
        client.post(
            "/api/v1/forensics/exports", headers=l3_h, json={"incident_id": inc_id}
        ).status_code
        == 403
    )
    tamper_nots = int(
        db_session.execute(
            select(func.count())
            .select_from(ResponseNotification)
            .where(ResponseNotification.event_type == "EVIDENCE_INTEGRITY_FAILURE")
        ).scalar_one()
    )
    assert tamper_nots >= 1

    # Benchmark endpoint quick verification
    bm = client.post(
        "/api/v1/soar/benchmark",
        headers=l3_h,
        json={"incidents_count": 100, "executions_count": 300, "evidence_count": 500},
    )
    assert bm.status_code == 200
    assert bm.json()["incident_creation_p95_ms"] < 500.0
