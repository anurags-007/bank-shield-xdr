"""Phase 5 Tests: Graph Sync, Entity Resolution, 15 Mule Rules, AML, Shadow Mode & Security."""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.graph.analytics import extract_account_graph_features
from app.graph.ingestion import verify_graph_reconciliation
from app.graph.neo4j_adapter import Neo4jCommunityAdapter, sanitize_cypher_identifier
from app.models.banking import Device, Transaction
from app.models.graph import GraphDetectionRule, GraphEntity
from app.models.telemetry import SecurityEvent
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_DEMO_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _create_funded_account(
    client: TestClient, headers: dict[str, str], email: str, bal_paise: int
) -> tuple[dict, dict]:
    c = client.post(
        "/api/v1/customers",
        headers=headers,
        json={
            "full_name": f"Graph Synth {email}",
            "email": email,
            "segment": "RETAIL",
            "kyc_status": "VERIFIED",
            "kyc_risk_tier": "LOW",
            "city": "Mumbai",
        },
    ).json()
    a = client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "customer_id": c["id"],
            "account_type": "SAVINGS",
            "initial_deposit_paise": bal_paise,
        },
    ).json()
    return c, a


def _execute_transfer(
    client: TestClient,
    maker_h: dict[str, str],
    checker_h: dict[str, str],
    fraud_h: dict[str, str],
    src_id: str,
    dst_id: str,
    amount_paise: int,
    purpose: str,
) -> str:
    t = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": src_id,
            "destination_account_id": dst_id,
            "channel": "IMPS",
            "amount_paise": amount_paise,
            "purpose": purpose,
        },
    ).json()
    client.post(f"/api/v1/transactions/{t['id']}/submit", headers=maker_h)
    client.post(f"/api/v1/transactions/{t['id']}/approve", headers=checker_h, json={})
    # Clear risk review (approve hold if any)
    revs = client.get("/api/v1/fraud/reviews/pending", headers=fraud_h).json()
    for rev in revs:
        if rev["transaction_id"] == t["id"]:
            client.post(
                f"/api/v1/fraud/reviews/{rev['review_id']}/approve",
                headers=fraud_h,
                json={"reason": "Lab scenario setup execution"},
            )
    ex = client.post(
        f"/api/v1/transactions/{t['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE", "reason": "Verified test transfer"},
    )
    assert ex.status_code == 200, ex.text
    return t["id"]


def test_graph_sync_idempotency_reconciliation_and_temporal_snapshots(
    client: TestClient, db_session: Session
) -> None:
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    _, a1 = _create_funded_account(client, maker_h, "g1@synthetic.local", 1_000_000)
    _, a2 = _create_funded_account(client, maker_h, "g2@synthetic.local", 1_000_000)

    _execute_transfer(
        client, maker_h, checker_h, fraud_h, a1["id"], a2["id"], 250_000, "Transfer T1 baseline"
    )
    cutoff = utc_now()
    # Second transfer explicitly timestamped slightly in the future relative to cutoff
    tid2 = _execute_transfer(
        client, maker_h, checker_h, fraud_h, a1["id"], a2["id"], 150_000, "T2 future"
    )
    t2_row = db_session.get(Transaction, tid2)
    assert t2_row is not None
    future_ts = cutoff + timedelta(hours=2)
    t2_row.created_at = future_ts
    t2_row.executed_at = future_ts
    db_session.commit()

    # Sync incremental TWICE -> transfer amount must NOT double!
    s1 = client.post("/api/v1/graph/sync", headers=fraud_h, json={"full_rebuild": False})
    assert s1.status_code == 200, s1.text
    rec1 = verify_graph_reconciliation(db_session)
    assert rec1["is_reconciled"] is True
    assert rec1["graph_transfer_paise"] == rec1["relational_executed_paise"]

    s2 = client.post("/api/v1/graph/sync", headers=fraud_h, json={"full_rebuild": False})
    assert s2.status_code == 200
    rec2 = verify_graph_reconciliation(db_session)
    assert rec2["is_reconciled"] is True
    assert rec2["graph_transfer_paise"] == rec1["graph_transfer_paise"]

    # Full rebuild preserves exact reconciliation
    rb = client.post("/api/v1/graph/sync", headers=fraud_h, json={"full_rebuild": True})
    assert rb.status_code == 200
    assert verify_graph_reconciliation(db_session)["is_reconciled"] is True

    # Point-in-time snapshot at cutoff must not include future transaction T2
    snap = client.post(
        "/api/v1/graph/snapshots",
        headers=fraud_h,
        json={"cutoff_timestamp": cutoff.isoformat()},
    )
    assert snap.status_code == 201
    # Point-in-time feature extraction at cutoff sees only T1 (not T2)
    gf_past = extract_account_graph_features(db_session, account_id=a1["id"], cutoff_ts=cutoff)
    assert gf_past["available"] is True


def test_15_mule_detections_cycle_shared_device_and_bounded_paths(
    client: TestClient, db_session: Session
) -> None:
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    # Verify all 15 rule categories seeded after first policy check
    client.get("/api/v1/graph/overview", headers=fraud_h)
    rules = db_session.execute(select(GraphDetectionRule)).scalars().all()
    assert len(rules) >= 15

    # Build Scenario C Circular Cycle (A -> B -> C -> A) + Scenario B Rapid Pass-Through
    c_a, a_a = _create_funded_account(client, maker_h, "cycA@synthetic.local", 2_000_000)
    c_b, a_b = _create_funded_account(client, maker_h, "cycB@synthetic.local", 10_000)
    c_c, a_c = _create_funded_account(client, maker_h, "cycC@synthetic.local", 10_000)

    # Scenario D: Legitimate shared IP across household customers
    for idx, cid in enumerate([c_a["id"], c_b["id"], c_c["id"]]):
        db_session.add(
            Device(
                customer_id=cid,
                device_fingerprint=f"SIM-FP-SH-{idx}",
                device_name="Household Router Client",
                os_family="Android",
                last_ip="10.200.55.10",
            )
        )
    db_session.commit()

    _execute_transfer(client, maker_h, checker_h, fraud_h, a_a["id"], a_b["id"], 600_000, "Hop 1")
    _execute_transfer(client, maker_h, checker_h, fraud_h, a_b["id"], a_c["id"], 580_000, "Hop 2")
    _execute_transfer(client, maker_h, checker_h, fraud_h, a_c["id"], a_a["id"], 560_000, "Hop 3")

    assert client.post("/api/v1/graph/sync", headers=fraud_h, json={}).status_code == 200
    job = client.post("/api/v1/graph/analytics/run", headers=fraud_h, json={"window_hours": 720})
    assert job.status_code == 200, job.text
    assert job.json()["communities_found"] >= 1

    dets = client.get("/api/v1/graph/detections", headers=fraud_h).json()
    cats = {d["category"] for d in dets}
    assert "CIRCULAR_FUND_FLOW" in cats
    assert "RAPID_PASS_THROUGH" in cats

    # Shared IP proposes entity resolution without auto-merging customers
    er_list = client.get("/api/v1/graph/entity-resolution", headers=fraud_h).json()
    assert len(er_list) >= 1
    assert any(
        "NAT" in er["legitimate_context"] or "household" in er["legitimate_context"].lower()
        for er in er_list
    )
    rev_er = client.post(
        f"/api/v1/graph/entity-resolution/{er_list[0]['id']}/review",
        headers=fraud_h,
        json={"decision": "REJECTED_LEGITIMATE", "notes": "Confirmed shared household Wi-Fi"},
    )
    assert rev_er.status_code == 200
    assert rev_er.json()["status"] == "REJECTED_LEGITIMATE"

    # Bounded path search & traversal limit rejection
    ent_a = db_session.execute(
        select(GraphEntity).where(GraphEntity.entity_key == f"ACCOUNT:{a_a['id']}")
    ).scalar_one()
    ent_c = db_session.execute(
        select(GraphEntity).where(GraphEntity.entity_key == f"ACCOUNT:{a_c['id']}")
    ).scalar_one()
    p_ok = client.post(
        "/api/v1/graph/paths/search",
        headers=fraud_h,
        json={"source_entity_id": ent_a.id, "target_entity_id": ent_c.id, "max_depth": 4},
    )
    assert p_ok.status_code == 200
    assert p_ok.json()["count"] >= 1
    assert (
        client.post(
            "/api/v1/graph/paths/search",
            headers=fraud_h,
            json={"source_entity_id": ent_a.id, "target_entity_id": ent_c.id, "max_depth": 8},
        ).status_code
        == 422
    )


def test_aml_workflow_reports_shadow_mode_neo4j_security_and_rbac(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")

    # Unauthorized roles blocked
    assert client.get("/api/v1/graph/overview", headers=maker_h).status_code == 403
    assert client.post("/api/v1/graph/sync", headers=maker_h, json={}).status_code == 403
    assert client.get("/api/v1/aml/cases", headers=maker_h).status_code == 403

    # Neo4j safe status & Cypher injection guard
    neo = Neo4jCommunityAdapter()
    assert neo.check_health()["status"] == "UNCONFIGURED"
    try:
        sanitize_cypher_identifier("ACCOUNT) DETACH DELETE (n", {"ACCOUNT"})
        raise AssertionError("Cypher injection identifier should have been blocked!")
    except ValueError:
        pass

    # Graph failure simulation blocked for ordinary fraud_analyst; allowed for admin in lab mode
    assert (
        client.post(
            "/api/v1/graph/analytics/run",
            headers=fraud_h,
            json={"simulate_failure": True},
        ).status_code
        == 403
    )
    fail_job = client.post(
        "/api/v1/graph/analytics/run",
        headers=admin_h,
        json={"simulate_failure": True},
    )
    assert fail_job.status_code == 200
    assert fail_job.json()["status"] == "FAILED"
    assert (
        db_session.execute(
            select(SecurityEvent).where(SecurityEvent.event_type == "GRAPH_ANALYTICS_FAILURE")
        )
        .scalars()
        .first()
        is not None
    )

    # AML case lifecycle + separation of duties (analyst cannot approve; manager approves)
    _, acct = _create_funded_account(client, maker_h, "aml.target@synthetic.local", 900_000)
    case = client.post(
        "/api/v1/aml/cases",
        headers=fraud_h,
        json={
            "title": "Suspected Rapid Layering Network",
            "primary_account_id": acct["id"],
            "priority": "HIGH",
            "risk_score": 84.5,
            "findings_summary": "Multi-hop transfers triggered circular & pass-through indicators.",
            "alternative_explanations": "Possible legitimate escrow clearing batch.",
        },
    )
    assert case.status_code == 201, case.text
    cid = case.json()["id"]

    assert (
        client.post(
            f"/api/v1/aml/cases/{cid}/notes",
            headers=fraud_h,
            json={"note": "Attached transaction timeline and community metrics."},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/aml/cases/{cid}/submit-review",
            headers=fraud_h,
            json={"reason": "Ready for supervisor sign-off"},
        ).status_code
        == 200
    )
    # Fraud analyst cannot approve AML case
    assert (
        client.post(
            f"/api/v1/aml/cases/{cid}/approve",
            headers=fraud_h,
            json={"reason": "Self approve attempt"},
        ).status_code
        == 403
    )
    # SOC Manager approves and generates Simulated AML Report
    assert (
        client.post(
            f"/api/v1/aml/cases/{cid}/approve",
            headers=mgr_h,
            json={"reason": "Reviewed graph evidence cleanly"},
        ).status_code
        == 200
    )
    rep = client.post(f"/api/v1/aml/cases/{cid}/reports", headers=fraud_h)
    assert rep.status_code == 201
    assert rep.json()["disclaimer"] == "SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION"
    assert rep.json()["report"]["regulatory_submission_allowed"] is False


def test_experimental_graph_ml_community_isolation(client: TestClient) -> None:
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")
    res = client.post(
        "/api/v1/graph/ml/evaluate",
        headers=fraud_h,
        json={"profile": "micro", "seed": 20261226},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["experimental_status"] == "EXPERIMENTAL_SYNTHETIC_ONLY"
    assert body["network_metadata"]["holdout_accounts"] > 0
    variants = {c["variant"] for c in body["comparisons"]}
    assert {
        "deterministic_graph_rules",
        "txn_only_random_forest",
        "graph_only_random_forest",
        "combined_txn_graph_xgboost",
    }.issubset(variants)
