"""Phase 9 Tests: Compliance, GRC, Zero Trust, AES-GCM Vault, Merkle Anchors, DPDP & DR."""

from pathlib import Path

import pyotp
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.enterprise.observability_dr_devsecops as obs_mod
import app.enterprise.zero_trust_crypto_privacy as zt_mod
import app.forensics.vault_engine as vault_mod
from app.core.security import generate_totp_secret
from app.enterprise.zero_trust_crypto_privacy import (
    decrypt_vault_evidence,
    verify_audit_checkpoint,
)
from app.models.banking import BankAccount, Customer
from app.models.enterprise_grc import (
    AuditCheckpoint,
    BackupArtifact,
    SecurityPolicyDoc,
)
from app.models.iam import User
from app.models.soar_forensics import ResponseNotification
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _patch_isolated_dirs(monkeypatch, tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    anchor_dir = tmp_path / "anchors"
    backup_dir = tmp_path / "backups"
    dr_dir = tmp_path / "dr_restore"
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", vault_dir)
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", anchor_dir)
    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", backup_dir)
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", dr_dir)


def test_compliance_catalog_evidence_and_separation_of_duties(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    aud_h = _login_headers(client, "auditor@bankshield.local")

    # 1. Verify 16 frameworks and 110 distinct controls
    fw = client.get("/api/v1/compliance/frameworks", headers=admin_h)
    assert fw.status_code == 200
    assert fw.json()["total"] == 16

    ctrls = client.get("/api/v1/compliance/controls?limit=200", headers=admin_h)
    assert ctrls.status_code == 200
    assert ctrls.json()["total"] == 110
    first_ctrl = ctrls.json()["controls"][0]

    # 2. Automated evidence collection
    col = client.post("/api/v1/compliance/evidence/collect", headers=admin_h)
    assert col.status_code == 200
    assert col.json()["evidence_links_created"] > 0
    assert col.json()["ledger_delta_paise"] == 0

    ov = client.get("/api/v1/compliance/overview", headers=aud_h)
    assert ov.status_code == 200
    assert ov.json()["evidence_coverage_pct"] > 0
    assert "do NOT constitute RBI approval" in ov.json()["disclaimer"]

    # 3. NOT_APPLICABLE requires justification (>=10 chars)
    bad_na = client.post(
        f"/api/v1/compliance/controls/{first_ctrl['id']}/assess",
        headers=admin_h,
        json={"status": "NOT_APPLICABLE", "findings": "short"},
    )
    assert bad_na.status_code == 400

    # 4. Assessor cannot self-review own assessment (SoD)
    admin_u = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    self_rev = client.post(
        f"/api/v1/compliance/controls/{first_ctrl['id']}/assess",
        headers=admin_h,
        json={
            "status": "VERIFIED_IN_LAB",
            "findings": "Assessed in authorized lab sandbox.",
            "reviewer_user_id": admin_u.id,
        },
    )
    assert self_rev.status_code == 403

    # 5. Exception requester (admin) cannot self-approve own exception
    exc_req = client.post(
        "/api/v1/compliance/exceptions",
        headers=admin_h,
        json={
            "control_id": first_ctrl["id"],
            "justification": "Temporary lab migration exception window for testing.",
            "compensating_controls": "Network isolation and continuous SIEM alert review.",
            "days_valid": 14,
        },
    )
    assert exc_req.status_code in (200, 201)
    exc_id = exc_req.json()["id"]
    self_exc = client.post(f"/api/v1/compliance/exceptions/{exc_id}/approve", headers=admin_h)
    assert self_exc.status_code == 403

    ok_exc = client.post(f"/api/v1/compliance/exceptions/{exc_id}/approve", headers=mgr_h)
    assert ok_exc.status_code == 200
    assert ok_exc.json()["status"] == "APPROVED"

    # 6. Regulatory report draft must stay human-reviewed draft only
    obs_res = client.get("/api/v1/compliance/regulatory-obligations", headers=admin_h)
    assert obs_res.status_code == 200
    first_ob = obs_res.json()["obligations"][0]["obligation_code"]
    draft = client.post(
        "/api/v1/compliance/regulatory-reports/draft",
        headers=admin_h,
        json={"obligation_code": first_ob},
    )
    assert draft.status_code == 200
    assert draft.json()["status"] == "DRAFT_HUMAN_REVIEW"
    assert draft.json()["content"]["auto_submit_disabled"] is True


def test_enterprise_risk_policy_dual_control_and_auditor_readonly(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    aud_h = _login_headers(client, "auditor@bankshield.local")

    # Create enterprise risk as Admin (becomes owner)
    r_resp = client.post(
        "/api/v1/governance/risks",
        headers=admin_h,
        json={
            "title": "Simulated Third-Party Connector Credential Exposure",
            "description": "Lab evaluation of connector vault rotation frequency.",
            "affected_assets": "Threat Intel Feeds",
            "threat": "Credential replay",
            "vulnerability": "Delayed rotation",
            "inherent_likelihood": 4,
            "inherent_impact": 5,
            "residual_likelihood": 2,
            "residual_impact": 3,
            "treatment": "MITIGATE",
        },
    )
    assert r_resp.status_code == 200
    risk_id = r_resp.json()["id"]
    assert r_resp.json()["residual_score"] == 6

    # Risk owner (mgr) cannot self-accept their own risk, whereas mgr accepts admin's risk
    mgr_risk = client.post(
        "/api/v1/governance/risks",
        headers=mgr_h,
        json={
            "title": "Manager Owned Risk Test",
            "description": "Verify owner cannot self-accept.",
            "affected_assets": "SOAR Engine",
            "threat": "Replay",
            "vulnerability": "Stale window",
            "inherent_likelihood": 3,
            "inherent_impact": 4,
            "residual_likelihood": 2,
            "residual_impact": 2,
            "treatment": "MITIGATE",
        },
    ).json()
    self_acc = client.post(
        f"/api/v1/governance/risks/{mgr_risk['id']}/accept",
        headers=mgr_h,
        json={"justification": "Attempting to self-accept own risk entry."},
    )
    assert self_acc.status_code == 403

    ok_acc = client.post(
        f"/api/v1/governance/risks/{risk_id}/accept",
        headers=mgr_h,
        json={
            "justification": "Compensating monitoring verified for 60-day lab window.",
            "days_valid": 60,
        },
    )
    assert ok_acc.status_code == 200

    # Policy author cannot self-activate policy
    pols = client.get("/api/v1/governance/policies", headers=mgr_h)
    assert pols.status_code == 200
    assert len(pols.json()["policies"]) == 16
    first_pol_id = pols.json()["policies"][0]["id"]
    pol_row = db_session.get(SecurityPolicyDoc, first_pol_id)
    assert pol_row is not None
    mgr_u = db_session.execute(
        select(User).where(User.email == "soc.manager@bankshield.local")
    ).scalar_one()
    pol_row.author_user_id = mgr_u.id
    db_session.commit()

    self_act = client.post(f"/api/v1/governance/policies/{first_pol_id}/activate", headers=mgr_h)
    assert self_act.status_code == 403

    # Auditor strictly read-only on Phase 9 mutating endpoints
    assert (
        client.post(
            "/api/v1/governance/risks",
            headers=aud_h,
            json={
                "title": "Blocked",
                "description": "Auditor write attempt",
                "affected_assets": "DB",
                "threat": "T",
                "vulnerability": "V",
                "inherent_likelihood": 2,
                "inherent_impact": 2,
                "residual_likelihood": 1,
                "residual_impact": 1,
            },
        ).status_code
        == 403
    )
    assert (
        client.post("/api/v1/backups", headers=aud_h, json={"scope": "DB_ONLY"}).status_code == 403
    )


def test_zero_trust_oidc_and_pam_break_glass(client: TestClient, db_session: Session) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")

    # Zero Trust checks: Deny expired session, Step-up without MFA, Allow clean context
    deny_res = client.post(
        "/api/v1/zero-trust/evaluate",
        headers=l3_h,
        json={
            "roles": ["soc_analyst_l3"],
            "mfa_verified": True,
            "session_age_minutes": 600,
            "device_trust_score": 90,
            "entity_risk_score": 10.0,
            "resource_sensitivity": "HIGHLY_RESTRICTED",
            "requested_action": "READ",
        },
    )
    assert deny_res.status_code == 200
    assert deny_res.json()["decision"] == "DENY"

    step_res = client.post(
        "/api/v1/zero-trust/evaluate",
        headers=l3_h,
        json={
            "roles": ["soc_analyst_l3"],
            "mfa_verified": False,
            "session_age_minutes": 15,
            "device_trust_score": 85,
            "entity_risk_score": 20.0,
            "resource_sensitivity": "HIGHLY_RESTRICTED",
            "requested_action": "APPROVE",
        },
    )
    assert step_res.json()["decision"] == "STEP_UP_REQUIRED"

    allow_res = client.post(
        "/api/v1/zero-trust/evaluate",
        headers=l3_h,
        json={
            "roles": ["soc_analyst_l3"],
            "mfa_verified": True,
            "session_age_minutes": 15,
            "device_trust_score": 85,
            "entity_risk_score": 20.0,
            "resource_sensitivity": "HIGHLY_RESTRICTED",
            "requested_action": "READ",
        },
    )
    assert allow_res.json()["decision"] == "ALLOW"

    # OIDC fixture validator explicitly marks live_keycloak_verified=False
    oidc_res = client.post(
        "/api/v1/zero-trust/oidc-validate",
        headers=l3_h,
        json={
            "claims": {
                "sub": "syn-user-1",
                "iss": "https://sso.bankshield.local/realms/bankshield",
                "aud": "bankshield-api",
                "exp": 1999999999,
                "iat": 1700000000,
                "nonce": "abc123",
            }
        },
    )
    assert oidc_res.status_code == 200
    assert oidc_res.json()["valid"] is True
    assert oidc_res.json()["live_keycloak_verified"] is False

    # Emergency break-glass requires MFA + triggers alert + blocks self-approval
    no_mfa_pam = client.post(
        "/api/v1/privileged-access/request",
        headers=l3_h,
        json={
            "target_privilege": "forensics:export",
            "grant_type": "EMERGENCY_BREAK_GLASS",
            "reason": "Critical synthetic vault investigation",
            "duration_minutes": 30,
        },
    )
    assert no_mfa_pam.status_code == 403

    l3_user = db_session.execute(
        select(User).where(User.email == "soc.l3@bankshield.local")
    ).scalar_one()
    mgr_user = db_session.execute(
        select(User).where(User.email == "soc.manager@bankshield.local")
    ).scalar_one()
    from app.core.mfa_crypto import encrypt_mfa_secret

    l3_secret = generate_totp_secret()
    mgr_secret = generate_totp_secret()
    l3_user.mfa_secret = encrypt_mfa_secret(
        db_session, user_id=l3_user.id, plaintext_secret=l3_secret
    )
    mgr_user.mfa_secret = encrypt_mfa_secret(
        db_session, user_id=mgr_user.id, plaintext_secret=mgr_secret
    )
    db_session.commit()

    ok_pam = client.post(
        "/api/v1/privileged-access/request",
        headers=l3_h,
        json={
            "target_privilege": "forensics:export",
            "grant_type": "EMERGENCY_BREAK_GLASS",
            "reason": "Critical synthetic vault investigation",
            "duration_minutes": 30,
            "mfa_code": pyotp.TOTP(l3_secret).now(),
        },
    )
    assert ok_pam.status_code == 200
    grant_id = ok_pam.json()["id"]
    assert (
        db_session.execute(
            select(ResponseNotification).where(
                ResponseNotification.event_type == "EMERGENCY_PAM_REQUESTED"
            )
        ).scalar_one_or_none()
        is not None
    )

    # Different manager with MFA approves
    app_pam = client.post(
        f"/api/v1/privileged-access/{grant_id}/approve",
        headers=mgr_h,
        json={"mfa_code": pyotp.TOTP(mgr_secret).now()},
    )
    assert app_pam.status_code == 200
    assert app_pam.json()["status"] == "ACTIVE"


def test_aes_gcm_vault_key_rotation_and_merkle_checkpoints(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    _patch_isolated_dirs(monkeypatch, tmp_path)
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    admin_h = _login_headers(client, "soc.admin@bankshield.local")

    # 1. Register synthetic forensic evidence
    ev_resp = client.post(
        "/api/v1/forensics/evidence",
        headers=l3_h,
        json={
            "file_name": "phase9_vault_sample.json",
            "evidence_type": "SECURITY_LOG_BUNDLE",
            "content_text": '{"synthetic_case":"BANK-P9-001","amount_paise":500000}',
        },
    )
    assert ev_resp.status_code in (200, 201)
    ev_id = ev_resp.json()["id"]

    # 2. Encrypt with AES-256-GCM & verify decryption
    enc_resp = client.post(f"/api/v1/crypto/evidence/{ev_id}/encrypt", headers=l3_h)
    assert enc_resp.status_code == 200

    dec_resp = client.get(f"/api/v1/crypto/evidence/{ev_id}/verify-decrypt", headers=l3_h)
    assert dec_resp.status_code == 200
    assert dec_resp.json()["integrity_verified"] is True

    # 3. Rotate VAULT_AES_GCM key via API -> re-encrypted artifact STILL decrypts cleanly!
    rot_resp = client.post(
        "/api/v1/crypto/keys/rotate",
        headers=admin_h,
        json={"purpose": "VAULT_AES_GCM"},
    )
    assert rot_resp.status_code == 200
    assert rot_resp.json()["version"] == 2
    assert rot_resp.json()["objects_re_encrypted"] >= 1
    pt_after_rotate = decrypt_vault_evidence(db_session, evidence_id=ev_id)
    assert b"BANK-P9-001" in pt_after_rotate

    # 4. Tamper ciphertext on disk -> AES-GCM authentication tag MUST fail
    from app.models.enterprise_grc import EvidenceEncryptionMetadata

    meta = db_session.execute(
        select(EvidenceEncryptionMetadata).where(EvidenceEncryptionMetadata.evidence_id == ev_id)
    ).scalar_one()
    enc_file = vault_mod.resolve_safe_vault_path(meta.encrypted_storage_key)
    raw = bytearray(enc_file.read_bytes())
    raw[-1] ^= 0xFF
    enc_file.write_bytes(bytes(raw))
    try:
        decrypt_vault_evidence(db_session, evidence_id=ev_id)
        raise AssertionError("Tampered ciphertext must fail AES-GCM verification!")
    except (InvalidTag, ValueError):
        pass

    # 5. Signed Merkle audit checkpoint + tamper rejection
    chk_resp = client.post("/api/v1/audit/checkpoints", headers=admin_h)
    assert chk_resp.status_code == 200
    chk_id = chk_resp.json()["id"]

    ver_ok = client.get(f"/api/v1/audit/checkpoints/{chk_id}/verify", headers=l3_h)
    assert ver_ok.status_code == 200
    assert ver_ok.json()["signature_valid"] is True

    chk_row = db_session.get(AuditCheckpoint, chk_id)
    assert chk_row is not None
    chk_row.manifest_json = '{"tampered":true}'
    db_session.commit()
    ver_bad = verify_audit_checkpoint(db_session, checkpoint_id=chk_id)
    assert ver_bad["signature_valid"] is False


def test_dpdp_privacy_legal_hold_block_and_config_drift(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    _patch_isolated_dirs(monkeypatch, tmp_path)
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # Place legal hold on a forensic item
    ev = client.post(
        "/api/v1/forensics/evidence",
        headers=l3_h,
        json={
            "file_name": "legal_hold_case.txt",
            "evidence_type": "TRANSACTION_SNAPSHOT",
            "content_text": "PMLA investigation snapshot",
        },
    ).json()
    hold_res = client.post(
        f"/api/v1/forensics/evidence/{ev['id']}/legal-hold",
        headers=admin_h,
        json={"reason": "Regulatory retention hold under PMLA synthetic drill"},
    )
    assert hold_res.status_code == 200

    # DPDP Erasure request must be blocked due to active legal hold!
    dpdp = client.post(
        "/api/v1/privacy/subject-requests",
        headers=admin_h,
        json={"request_type": "ERASURE", "subject_ref": "HOLD-CUST-SYN-999"},
    )
    assert dpdp.status_code == 200
    assert dpdp.json()["status"] == "BLOCKED_LEGAL_HOLD"

    # Config drift scan catches insecure debug/CORS overrides
    drift = client.post(
        "/api/v1/assurance/config-drift/scan",
        headers=admin_h,
        json={"override_settings": {"app_debug": True, "cors_origins": ["*"]}},
    )
    assert drift.status_code == 200
    assert drift.json()["drift_count"] >= 2


def test_observability_encrypted_backup_isolated_dr_and_sbom(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    _patch_isolated_dirs(monkeypatch, tmp_path)
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")

    # Add synthetic customer + account so isolated restore verifies ledger/accounts count
    cust = Customer(
        customer_code="CUST-P9-DR01",
        full_name="DR Drill Customer Sim",
        email="dr01@synthetic.local",
        phone_masked="+91-XXXX-9901",
        pan_masked="PDRZZ9901A",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(cust)
    db_session.flush()
    db_session.add(
        BankAccount(
            account_number="SIM990099100001",
            customer_id=cust.id,
            account_type="SAVINGS",
            status="ACTIVE",
            balance_paise=500_000,
        )
    )
    db_session.commit()

    # 1. Prometheus metrics text format without PII/high-cardinality labels
    prom = client.get("/api/v1/observability/prometheus", headers=admin_h)
    assert prom.status_code == 200
    assert "bankshield_ledger_parity_delta_paise 0" in prom.text
    assert "customer_id=" not in prom.text
    assert "account_number=" not in prom.text

    # 2. Encrypted backup creation & verification
    bkp = client.post("/api/v1/backups", headers=admin_h, json={"scope": "FULL_SQLITE_AND_CONFIG"})
    assert bkp.status_code == 200
    bkp_id = bkp.json()["id"]

    ver = client.post(f"/api/v1/backups/{bkp_id}/verify", headers=admin_h)
    assert ver.status_code == 200
    assert ver.json()["passed"] is True

    # 3. Dual-control isolated restore (requester admin cannot self-approve; manager approves)
    rst_req = client.post(
        "/api/v1/restores/request", headers=admin_h, json={"backup_job_id": bkp_id}
    )
    assert rst_req.status_code == 200
    rst_id = rst_req.json()["id"]

    self_rst = client.post(f"/api/v1/restores/{rst_id}/approve-execute", headers=admin_h, json={})
    assert self_rst.status_code == 403

    exec_rst = client.post(f"/api/v1/restores/{rst_id}/approve-execute", headers=mgr_h, json={})
    assert exec_rst.status_code == 200
    assert exec_rst.json()["ledger_delta_paise"] == 0
    assert exec_rst.json()["restored_accounts_count"] >= 1
    assert "dr_restore" in exec_rst.json()["restored_dir"]

    # 4. Corrupted backup must fail verification and block restore execution
    bkp2 = client.post("/api/v1/backups", headers=admin_h, json={"scope": "TAMPER_TEST"}).json()
    art2 = db_session.execute(
        select(BackupArtifact).where(BackupArtifact.backup_job_id == bkp2["id"])
    ).scalar_one()
    b_path = (tmp_path / "backups" / art2.storage_key).resolve()
    raw = bytearray(b_path.read_bytes())
    raw[0] ^= 0xFF
    b_path.write_bytes(bytes(raw))

    rst_bad = client.post(
        "/api/v1/restores/request", headers=admin_h, json={"backup_job_id": bkp2["id"]}
    ).json()
    bad_exec = client.post(
        f"/api/v1/restores/{rst_bad['id']}/approve-execute", headers=mgr_h, json={}
    )
    assert bad_exec.status_code == 403

    # 5. Automated DR drill suite + CycloneDX 1.5 SBOM
    drill = client.post("/api/v1/disaster-recovery/drills/run", headers=mgr_h)
    assert drill.status_code == 200
    assert drill.json()["passed"] is True
    assert drill.json()["ledger_delta_paise"] == 0

    sbom = client.post("/api/v1/devsecops/sbom/generate", headers=admin_h)
    assert sbom.status_code == 200
    assert sbom.json()["sbom_format"] == "CycloneDX-1.5-JSON"
    assert sbom.json()["component_count"] >= 10
