"""Phase 7 Tests: Unified Signals, Lineage Dedup, Temporal Correlation, Risk, Graph, Exposure."""

import time
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.banking import BankAccount, Customer, Transaction
from app.models.correlation import (
    CorrelationRule,
    CyberFraudInvestigation,
    FinancialExposureAssessment,
)
from app.security_analytics.api_security import validate_external_url_safe
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_evidence_lineage_prevents_double_counting_and_circular_signals(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # Circular derived signal must be rejected cleanly
    circ = client.post(
        "/api/v1/correlation/signals/ingest",
        headers=l3_h,
        json={
            "source_module": "UNIFIED_RISK",
            "signal_category": "SELF_LOOP",
            "severity": "CRITICAL",
            "confidence": 0.99,
            "source_risk_score": 99.0,
        },
    )
    assert circ.status_code == 400

    # 1. Duplicate alerts from ONE root_event_id across 4 modules -> 1 independent group!
    cust_dup = "CUST-DUP-TEST-01"
    for mod in ("SIEM_ALERT", "ATO", "UEBA", "FRAUD_ML"):
        r = client.post(
            "/api/v1/correlation/signals/ingest",
            headers=l3_h,
            json={
                "source_module": mod,
                "signal_category": "DUPLICATE_ROOT_TEST",
                "severity": "MEDIUM",
                "confidence": 0.80,
                "source_risk_score": 55.0,
                "customer_id": cust_dup,
                "root_event_id": "ROOT-SINGLE-EVENT-999",
            },
        )
        assert r.status_code == 200, r.text

    risk_dup = client.get(
        f"/api/v1/unified-risk/entities/{cust_dup}?entity_type=CUSTOMER",
        headers=l3_h,
    )
    assert risk_dup.status_code == 200, risk_dup.text
    dup_body = risk_dup.json()
    assert dup_body["independent_evidence_groups"] == 1
    assert dup_body["duplicate_evidence_removed"] >= 3
    # Single root capped without multi-domain boost (< 60)
    assert dup_body["unified_risk_score"] < 55.0

    # 2. Three genuinely independent root events across distinct modules -> multi-domain boost!
    cust_ind = "CUST-INDEP-TEST-02"
    for idx, (mod, root_id) in enumerate(
        [("ATO", "ROOT-IND-A"), ("FRAUD_ML", "ROOT-IND-B"), ("MULE_GRAPH", "ROOT-IND-C")]
    ):
        r = client.post(
            "/api/v1/correlation/signals/ingest",
            headers=l3_h,
            json={
                "source_module": mod,
                "signal_category": f"INDEP_{idx}",
                "severity": "HIGH",
                "confidence": 0.88,
                "source_risk_score": 78.0,
                "customer_id": cust_ind,
                "root_event_id": root_id,
            },
        )
        assert r.status_code == 200, r.text

    risk_ind = client.get(
        f"/api/v1/unified-risk/entities/{cust_ind}?entity_type=CUSTOMER",
        headers=l3_h,
    )
    assert risk_ind.status_code == 200
    ind_body = risk_ind.json()
    assert ind_body["independent_evidence_groups"] == 3
    assert ind_body["unified_risk_score"] > dup_body["unified_risk_score"]


def test_temporal_correlation_late_events_crash_recovery_and_28_rules(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # Verify >= 28 CORR7 rules exist
    r_rules = client.get("/api/v1/correlation/rules", headers=l3_h)
    assert r_rules.status_code == 200
    assert len(r_rules.json()) >= 28

    now = utc_now()
    cust_id = "CUST-CORR-SEQ-01"

    # Ordered sequence ATO -> FRAUD_ML -> MULE_GRAPH within window
    for mod, delta_min, root in [
        ("ATO", 25, "SEQ-R1"),
        ("FRAUD_ML", 15, "SEQ-R2"),
        ("MULE_GRAPH", 10, "SEQ-R3"),
    ]:
        res = client.post(
            "/api/v1/correlation/signals/ingest",
            headers=l3_h,
            json={
                "source_module": mod,
                "signal_category": f"SEQ_{mod}",
                "severity": "CRITICAL",
                "confidence": 0.90,
                "source_risk_score": 85.0,
                "customer_id": cust_id,
                "root_event_id": root,
                "occurred_at_iso": (now - timedelta(minutes=delta_min)).isoformat(),
            },
        )
        assert res.status_code == 200

    # Run incremental correlation + investigation consolidation
    j1 = client.post(
        "/api/v1/correlation/jobs",
        headers=l3_h,
        json={"job_type": "INCREMENTAL", "window_hours": 24, "simulate_crash": False},
    )
    assert j1.status_code == 200, j1.text
    assert j1.json()["matches_created"] >= 1
    assert j1.json()["investigations_created"] >= 1

    # Simulate recoverable crash prior to watermark advance (Scenario I)
    jc = client.post(
        "/api/v1/correlation/jobs",
        headers=l3_h,
        json={"job_type": "INCREMENTAL", "window_hours": 24, "simulate_crash": True},
    )
    assert jc.status_code == 200
    assert jc.json()["status"] == "FAILED_RECOVERABLE"

    # Late-arriving out-of-order signal (occurred BEFORE previous watermark!) -> Scenario H
    r_late = client.post(
        "/api/v1/correlation/signals/ingest",
        headers=l3_h,
        json={
            "source_module": "THREAT_INTEL",
            "signal_category": "LATE_TI_CORROBORATION",
            "severity": "HIGH",
            "confidence": 0.92,
            "source_risk_score": 88.0,
            "customer_id": cust_id,
            "root_event_id": "SEQ-R4-LATE",
            "occurred_at_iso": (now - timedelta(minutes=30)).isoformat(),
        },
    )
    assert r_late.status_code == 200

    j2 = client.post(
        "/api/v1/correlation/jobs",
        headers=l3_h,
        json={"job_type": "INCREMENTAL", "window_hours": 24, "simulate_crash": False},
    )
    assert j2.status_code == 200
    assert j2.json()["status"] == "COMPLETED"

    # Must consolidate into ONE investigation for CUST-CORR-SEQ-01, NOT duplicate cases!
    invs = (
        db_session.execute(
            select(CyberFraudInvestigation).where(
                CyberFraudInvestigation.primary_entity_id == cust_id
            )
        )
        .scalars()
        .all()
    )
    assert len(invs) == 1
    assert invs[0].unified_risk_score >= 80.0


def test_exact_exposure_hard_controls_merge_split_policy_governance_and_ssrf(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")

    # 1. Hardened SSRF bypass checks (IPv4-mapped IPv6, link-local, file, userinfo)
    for bad in (
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/latest",
        "http://[fe80::1]/meta",
        "file:///etc/passwd",
        "http://admin:secret@example.com/",
    ):
        ok, _ = validate_external_url_safe(bad, resolve_dns=False)
        assert ok is False, bad

    # 2. Exact integer-paise financial exposure without double-counting transactions
    c = Customer(
        customer_code="CUST-P7-EXP",
        full_name="Exposure Customer Sim",
        email="p7exp@synthetic.local",
        phone_masked="+91-XXXX-7777",
        pan_masked="EXPZZ1234A",
        segment="RETAIL",
        kyc_status="VERIFIED",
    )
    db_session.add(c)
    db_session.flush()
    a1 = BankAccount(
        account_number="SIM990077000001",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=900_000,
    )
    a2 = BankAccount(
        account_number="SIM990077000002",
        customer_id=c.id,
        account_type="SAVINGS",
        status="ACTIVE",
        balance_paise=100_000,
    )
    db_session.add_all([a1, a2])
    db_session.flush()
    txn = Transaction(
        txn_reference="TXN-P7-EXPOSURE-01",
        source_account_id=a1.id,
        destination_account_id=a2.id,
        channel="UPI",
        amount_paise=250_000,
        purpose="Simulated Fraud Payout",
        status="ON_HOLD",
        payload_hash="a" * 64,
    )
    db_session.add(txn)
    db_session.commit()

    # Link SAME transaction across 3 signals + Maker-Checker violation (hard control override!)
    s_ids = []
    for mod, root in [("MAKER_CHECKER", "EXP-R1"), ("FRAUD_ML", "EXP-R2"), ("ATO", "EXP-R3")]:
        res = client.post(
            "/api/v1/correlation/signals/ingest",
            headers=l3_h,
            json={
                "source_module": mod,
                "signal_category": "CONTROL_OR_FRAUD",
                "severity": "CRITICAL",
                "confidence": 0.90,
                "source_risk_score": 40.0 if mod == "FRAUD_ML" else 85.0,
                "customer_id": c.id,
                "bank_account_id": a1.id,
                "transaction_id": txn.id,
                "root_event_id": root,
            },
        )
        assert res.status_code == 200
        s_ids.append(res.json()["id"])

    # Hard control precedence: MAKER_CHECKER overrides low ML score -> BLOCK_BY_EXISTING_POLICY
    risk_hard = client.get(
        f"/api/v1/unified-risk/entities/{c.id}?entity_type=CUSTOMER",
        headers=l3_h,
    )
    assert risk_hard.status_code == 200
    assert risk_hard.json()["hard_control_decision"] == "BLOCK_BY_EXISTING_POLICY"
    assert risk_hard.json()["unified_risk_score"] >= 85.0

    j_res = client.post(
        "/api/v1/correlation/jobs",
        headers=l3_h,
        json={"job_type": "INCREMENTAL", "window_hours": 24, "simulate_crash": False},
    )
    assert j_res.status_code == 200

    inv = db_session.execute(
        select(CyberFraudInvestigation).where(CyberFraudInvestigation.primary_entity_id == c.id)
    ).scalar_one()
    exp = db_session.execute(
        select(FinancialExposureAssessment).where(
            FinancialExposureAssessment.investigation_id == inv.id
        )
    ).scalar_one()
    # Transaction linked to 3 signals must ONLY be counted ONCE (250,000 paise, not 750,000!)
    assert exp.unique_txn_count == 1
    assert exp.total_suspicious_paise == 250_000
    assert exp.held_paise == 250_000

    # 3. Evidence Graph bounded retrieval (< 1s) + Feedback + Threat Hunting + Split & Merge
    g_res = client.get(f"/api/v1/investigations/{inv.id}/graph", headers=l3_h)
    assert g_res.status_code == 200
    assert g_res.json()["node_count"] >= 3
    assert g_res.json()["latency_ms"] < 1000.0

    fb_res = client.post(
        f"/api/v1/investigations/{inv.id}/feedback",
        headers=l3_h,
        json={"decision": "CONFIRMED_SYNTHETIC_FRAUD", "reason": "Verified synthetic chain"},
    )
    assert fb_res.status_code == 200
    assert fb_res.json()["approved_for_tuning"] is False

    hunt_res = client.post(
        "/api/v1/threat-hunting/search",
        headers=l3_h,
        json={"entity_query": c.id},
    )
    assert hunt_res.status_code == 200
    assert len(hunt_res.json()["signals_matched"]) >= 3

    split_res = client.post(
        f"/api/v1/investigations/{inv.id}/split",
        headers=l3_h,
        json={
            "signal_ids": [s_ids[0]],
            "title": "Split Child Case",
            "reason": "Track control separately",
        },
    )
    assert split_res.status_code == 200
    child_id = split_res.json()["child_id"]

    merge_res = client.post(
        f"/api/v1/investigations/{child_id}/merge",
        headers=l3_h,
        json={"target_investigation_id": inv.id, "reason": "Re-consolidating verified case"},
    )
    assert merge_res.status_code == 200
    assert merge_res.json()["merged_into_id"] == inv.id

    # 4. Dual-control Risk Policy Governance + RBAC denial
    assert client.get("/api/v1/investigations", headers=maker_h).status_code == 403
    pol_draft = client.post(
        "/api/v1/unified-risk/policies",
        headers=l3_h,
        json={
            "policy_code": "P7_SHADOW_TEST",
            "name": "Shadow Policy",
            "weights": {
                "financial_fraud": 0.30,
                "identity_ato": 0.20,
                "mule_graph": 0.15,
                "insider_approval": 0.10,
                "api_security": 0.08,
                "endpoint": 0.07,
                "network": 0.05,
                "threat_intel": 0.05,
            },
            "thresholds": {"low_max": 29, "medium_max": 59, "high_max": 79, "critical_min": 80},
            "change_reason": "Lab calibration",
        },
    )
    assert pol_draft.status_code == 201
    pol_id = pol_draft.json()["id"]
    assert (
        client.post(f"/api/v1/unified-risk/policies/{pol_id}/evaluate", headers=l3_h).status_code
        == 200
    )
    # Maker/Author (l3_h) lacks policy_review -> 403; even if attempted by same user
    assert (
        client.post(f"/api/v1/unified-risk/policies/{pol_id}/activate", headers=l3_h).status_code
        == 403
    )
    # Independent reviewer (soc.manager) activates -> 200
    assert (
        client.post(f"/api/v1/unified-risk/policies/{pol_id}/activate", headers=mgr_h).status_code
        == 200
    )


def test_unified_risk_latency_under_500ms_and_ablation_benchmark(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    t0 = time.perf_counter()
    res_risk = client.get(
        "/api/v1/unified-risk/entities/CUST-BENCH-LAT?entity_type=CUSTOMER",
        headers=l3_h,
    )
    lat_ms = (time.perf_counter() - t0) * 1000.0
    assert res_risk.status_code == 200
    assert lat_ms < 500.0

    eval_res = client.post(
        "/api/v1/correlation/evaluate",
        headers=l3_h,
        json={"profile": "small", "seeds": [20261226, 20261227]},
    )
    assert eval_res.status_code == 200, eval_res.text
    comps = eval_res.json()["comparisons"]
    assert len(comps) == 10
    p7_full = [c for c in comps if c["variant"] == "phase7_unified_correlation_full"]
    indep = [c for c in comps if c["variant"] == "independent_alerts_baseline"]
    assert p7_full[0]["precision"] > indep[0]["precision"]
    assert p7_full[0]["consolidation_ratio"] >= 1.5
    assert (
        int(db_session.execute(select(func.count()).select_from(CorrelationRule)).scalar_one())
        >= 28
    )
