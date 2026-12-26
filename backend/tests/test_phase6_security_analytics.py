"""Phase 6 Tests: ATO, UEBA, Insider, API Security, Network, Endpoint, TI & Entity Risk."""

import time
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.events import emit_security_event
from app.core.security import utc_now
from app.models.banking import BankAccount, Beneficiary, Customer, Device, Employee
from app.models.security_analytics import SecurityEntityProfile
from app.models.siem import DetectionRule
from app.security_analytics.api_security import validate_external_url_safe
from app.security_analytics.ueba_engine import score_statistical_anomalies_for_profile
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_ato_single_ip_guard_multi_indicator_and_no_auto_freeze(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # Customer 1: single unfamiliar IP only -> must NOT over-classify as compromised (<= 28)
    c1 = Customer(
        customer_code="CUST-P6-LOW",
        full_name="Single IP Customer",
        email="p6low@synthetic.local",
        phone_masked="+91-XXXX-0001",
        pan_masked="ABCDE1234F",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(c1)
    db_session.flush()
    emit_security_event(
        db_session,
        event_type="AUTH_LOGIN_SUCCESS",
        category="AUTH",
        severity="INFO",
        summary="Single unfamiliar IP login",
        ip_address="203.0.113.10",
        customer_id=c1.id,
        correlation_id="p6-ato-low",
    )
    db_session.commit()

    r_low = client.post(
        "/api/v1/security-analytics/ato/assess",
        headers=l3_h,
        json={"customer_id": c1.id, "window_hours": 24},
    )
    assert r_low.status_code == 200, r_low.text
    low_body = r_low.json()
    assert low_body["ato_risk_score"] <= 28.0
    assert low_body["risk_tier"] == "LOW"
    assert low_body["auto_permanent_suspension"] is False

    # Customer 2: Multi-indicator ATO scenario
    c2 = Customer(
        customer_code="CUST-P6-HIGH",
        full_name="Compromised Test Customer",
        email="p6high@synthetic.local",
        phone_masked="+91-XXXX-0002",
        pan_masked="ABCDE9999Z",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(c2)
    db_session.flush()
    acct = BankAccount(
        account_number="SIM990066000002",
        customer_id=c2.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=500_000,
    )
    db_session.add(acct)
    db_session.add(
        Device(
            customer_id=c2.id,
            device_fingerprint="DEV-NEW-UNTRUSTED-66",
            device_name="Untrusted Test Phone",
            os_family="ANDROID_SIM",
            is_trusted=False,
        )
    )
    db_session.add(
        Beneficiary(
            customer_id=c2.id,
            beneficiary_name="Rapid Bene Sim",
            account_number="SIM990088000099",
            ifsc_code="BSIM0000001",
            status="PENDING_COOLING",
            cooling_until=utc_now() + timedelta(hours=24),
        )
    )
    for idx in range(4):
        emit_security_event(
            db_session,
            event_type="AUTH_LOGIN_FAILED",
            category="AUTH",
            severity="MEDIUM",
            summary=f"Failed login burst {idx}",
            ip_address="198.51.100.66",  # TI flagged synthetic IP
            customer_id=c2.id,
            correlation_id="p6-ato-high",
            metadata={"impossible_travel": True},
        )
    emit_security_event(
        db_session,
        event_type="AUTH_MFA_DISABLED",
        category="AUTH",
        severity="CRITICAL",
        summary="Unexpected MFA change",
        ip_address="203.0.113.55",
        customer_id=c2.id,
        correlation_id="p6-ato-high",
    )
    db_session.commit()

    r_high = client.post(
        "/api/v1/security-analytics/ato/assess",
        headers=l3_h,
        json={"customer_id": c2.id, "window_hours": 24},
    )
    assert r_high.status_code == 200, r_high.text
    high_body = r_high.json()
    assert high_body["ato_risk_score"] >= 80.0
    assert high_body["risk_tier"] == "CRITICAL"
    assert high_body["auto_permanent_suspension"] is False
    # Verify customer account status was NOT permanently suspended automatically
    db_session.refresh(acct)
    assert acct.status == "ACTIVE"


def test_ueba_cold_start_statistical_ml_comparison_and_peer_groups(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # Verify cold-start guard (< 5 observations) vs statistical detector
    prof = SecurityEntityProfile(
        entity_type="CUSTOMER",
        external_id="CUST-UEBA-STAT-TEST",
        display_label="Statistical UEBA Unit Test",
        role_or_category="RETAIL",
        department="RETAIL_OR_CORP_BANKING",
    )
    db_session.add(prof)
    db_session.flush()
    cold = score_statistical_anomalies_for_profile(
        db_session,
        entity_profile=prof,
        domain="FINANCIAL",
        metric_name="txn_amount",
        series=[100.0, 110.0, 105.0],
        observed_value=9500.0,
        record_db=False,
    )
    assert cold["cold_start"] is True

    warm = score_statistical_anomalies_for_profile(
        db_session,
        entity_profile=prof,
        domain="FINANCIAL",
        metric_name="txn_amount",
        series=[100.0, 105.0, 98.0, 102.0, 101.0, 99.0, 104.0],
        observed_value=450.0,
        record_db=True,
    )
    assert warm["cold_start"] is False
    assert warm["z_score"] > 3.0
    assert warm["robust_mad_z"] > 3.0
    assert warm["iqr_anomaly"] is True
    assert warm["composite_anomaly_score"] >= 50.0
    db_session.commit()

    r_base = client.post(
        "/api/v1/security-analytics/ueba/baselines/compute?window_days=14",
        headers=l3_h,
    )
    assert r_base.status_code == 200, r_base.text
    assert r_base.json()["peer_groups"] >= 10

    r_eval = client.post(
        "/api/v1/security-analytics/ueba/evaluate",
        headers=l3_h,
        json={"profile": "micro", "seed": 20261226},
    )
    assert r_eval.status_code == 200, r_eval.text
    eval_body = r_eval.json()
    assert eval_body["holdout_entities"] > 0
    algos = {m["algorithm"]: m for m in eval_body["comparisons"]}
    assert {
        "Z_SCORE",
        "ROBUST_MAD_Z",
        "IQR_FENCE",
        "ISOLATION_FOREST",
        "LOCAL_OUTLIER_FACTOR",
    }.issubset(algos.keys())
    assert algos["ISOLATION_FOREST"]["is_experimental"] is True
    assert algos["Z_SCORE"]["is_experimental"] is False


def test_insider_threat_workflow_rbac_and_separation_of_duties(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")
    aud_h = _login_headers(client, "auditor@bankshield.local")

    emp = Employee(
        employee_code="EMP-P6-001",
        full_name="Test Operator Insider Sim",
        department="OPERATIONS",
        role_title="BANKING_MAKER",
        branch_code="MUM-SIM-01",
    )
    db_session.add(emp)
    db_session.flush()
    for i in range(4):
        emit_security_event(
            db_session,
            event_type="RBAC_ACCESS_DENIED",
            category="INSIDER",
            severity="HIGH",
            summary="Denied EMP-P6-001 access probe",
            synthetic_label="INSIDER_SUSPECT",
            correlation_id="p6-ins",
            metadata={"employee_id": emp.id, "idx": i},
        )
    db_session.commit()

    # Non-insider role rejected cleanly (RBAC)
    assert (
        client.get("/api/v1/security-analytics/insider/cases", headers=maker_h).status_code == 403
    )
    # Auditor can read, cannot mutate
    assert client.get("/api/v1/security-analytics/insider/cases", headers=aud_h).status_code == 200
    assert (
        client.post(
            "/api/v1/security-analytics/insider/cases",
            headers=aud_h,
            json={"employee_id": emp.id, "title": "Auditor Mutate Fail", "notes": "n/a"},
        ).status_code
        == 403
    )

    r_eval = client.post(
        "/api/v1/security-analytics/insider/evaluate",
        headers=l3_h,
        json={"employee_id": emp.id, "window_hours": 168},
    )
    assert r_eval.status_code == 200, r_eval.text
    assert "no keystroke logging" in r_eval.json()["privacy_notice"].lower()

    # Manager opens case, then tries to self-review -> 403!
    r_open_mgr = client.post(
        "/api/v1/security-analytics/insider/cases",
        headers=mgr_h,
        json={"employee_id": emp.id, "title": "Self-Review Check Case", "notes": "Opened by mgr"},
    )
    assert r_open_mgr.status_code == 201, r_open_mgr.text
    mgr_case_id = r_open_mgr.json()["id"]
    r_self = client.post(
        f"/api/v1/security-analytics/insider/cases/{mgr_case_id}/review",
        headers=mgr_h,
        json={"classification": "AUTHORIZED_ACTIVITY", "supervisor_notes": "Self review blocked"},
    )
    assert r_self.status_code == 403

    # L3 opens case -> Manager reviews/closes cleanly -> 200!
    r_open_l3 = client.post(
        "/api/v1/security-analytics/insider/cases",
        headers=l3_h,
        json={"employee_id": emp.id, "title": "Dual Control Insider Case", "notes": "Opened by L3"},
    )
    assert r_open_l3.status_code == 201, r_open_l3.text
    l3_case_id = r_open_l3.json()["id"]
    r_rev = client.post(
        f"/api/v1/security-analytics/insider/cases/{l3_case_id}/review",
        headers=mgr_h,
        json={
            "classification": "ACCIDENTAL_POLICY_VIOLATION",
            "supervisor_notes": "Verified with operations lead; training assigned.",
        },
    )
    assert r_rev.status_code == 200, r_rev.text
    assert r_rev.json()["status"] == "CLOSED"


def test_api_ssrf_network_endpoint_ti_stix_entity_risk_and_84_rules(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # 1. OWASP API7:2023 SSRF preventive validator
    ok_priv, _ = validate_external_url_safe("http://169.254.169.254/latest/meta-data/")
    ok_loop, _ = validate_external_url_safe("http://127.0.0.1:8000/internal")
    ok_rfc1918, _ = validate_external_url_safe("http://10.0.0.12/admin")
    ok_pub, _ = validate_external_url_safe("https://threatfeed.sim.invalid/stix.json")
    assert ok_priv is False
    assert ok_loop is False
    assert ok_rfc1918 is False
    assert ok_pub is True

    # 2. API Security inventory + telemetry analyzer
    r_inv = client.get("/api/v1/security-analytics/api-security/inventory", headers=l3_h)
    assert r_inv.status_code == 200, r_inv.text
    assert len(r_inv.json()["inventory"]) >= 25
    assert "API1:2023" in r_inv.json()["owasp_top_10_2023"]
    r_ana = client.post(
        "/api/v1/security-analytics/api-security/analyze?window_minutes=60", headers=l3_h
    )
    assert r_ana.status_code == 200, r_ana.text

    # 3. STIX 2.1 import + Network Suricata/Zeek + Endpoint Win/Linux ingest + TI match sweep
    stix_res = client.post(
        "/api/v1/security-analytics/threat-intel/stix/import",
        headers=l3_h,
        json={
            "source_code": "STIX_2_1",
            "bundle": {
                "type": "bundle",
                "objects": [
                    {
                        "type": "indicator",
                        "name": "SIM_STIX_C2",
                        "confidence": 91,
                        "pattern": "[ipv4-addr:value = '198.51.100.77']",
                    }
                ],
            },
        },
    )
    assert stix_res.status_code == 200, stix_res.text
    assert stix_res.json()["imported_indicators"] == 1

    net_res = client.post(
        "/api/v1/security-analytics/network/ingest",
        headers=l3_h,
        json={
            "records": [
                {
                    "sensor": "suricata_eve",
                    "log_type": "alert",
                    "src_ip": "10.20.4.18",
                    "dst_ip": "198.51.100.77",
                    "dst_port": 443,
                    "signature": "ET MALWARE Stix Hit Sim",
                    "severity": "CRITICAL",
                },
                {
                    "sensor": "zeek_json",
                    "log_type": "dns",
                    "src_ip": "10.20.4.18",
                    "dst_ip": "192.0.2.53",
                    "domain_query": "z9x8c7v6b5n4m3l2k1j0h9g8f7d6s5.tunnel.sim.invalid",
                },
            ]
        },
    )
    assert net_res.status_code == 200, net_res.text
    assert net_res.json()["flows_ingested"] == 2
    assert net_res.json()["findings_created"] >= 2

    endp_res = client.post(
        "/api/v1/security-analytics/endpoint/ingest",
        headers=l3_h,
        json={
            "records": [
                {
                    "hostname": "WIN-CBS-OPS-01.sim.local",
                    "os_family": "WINDOWS",
                    "source_type": "windows_event_log",
                    "event_code": "4625",
                    "process_name": "powershell.exe",
                    "severity": "HIGH",
                    "summary": "Encoded PowerShell simulation",
                }
            ]
        },
    )
    assert endp_res.status_code == 200, endp_res.text
    assert endp_res.json()["findings_created"] == 1

    sweep_res = client.post("/api/v1/security-analytics/threat-intel/match-sweep", headers=l3_h)
    assert sweep_res.status_code == 200, sweep_res.text
    assert sweep_res.json()["matches_recorded"] >= 1

    # 4. Unified Entity Risk score & latency (< 500ms)
    prof = SecurityEntityProfile(
        entity_type="HOST",
        external_id="10.20.4.18",
        display_label="WIN-CBS-OPS-01 (10.20.4.18)",
        role_or_category="ENDPOINT_HOST",
        department="CBS_INFRA",
        last_seen_at=utc_now() - timedelta(minutes=1),
    )
    db_session.add(prof)
    db_session.commit()

    t0 = time.perf_counter()
    risk_res = client.post(
        "/api/v1/security-analytics/entities/risk-score",
        headers=l3_h,
        json={"entity_profile_id": prof.id, "window_hours": 168},
    )
    lat_ms = (time.perf_counter() - t0) * 1000.0
    assert risk_res.status_code == 200, risk_res.text
    assert risk_res.json()["risk_score"] > 0.0
    assert lat_ms < 500.0

    # 5. Total detection rules across Phase 3 + Phase 6 >= 84
    total_rules = int(
        db_session.execute(select(func.count()).select_from(DetectionRule)).scalar_one()
    )
    assert total_rules >= 84
