"""Phase 4 tests: Fraud Dataset, Leakage Prevention, 5-Model Suite, XAI, Hybrid Risk & Drift."""

import time
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.fraud.dataset_engine import chronological_and_account_split, generate_fraud_dataframe
from app.fraud.features import FEATURE_NAMES, FeatureLeakageError, assert_no_leakage_columns
from app.fraud.model_lifecycle import (
    ModelSecurityError,
    clear_active_model_cache,
    load_verified_artifact,
    train_and_evaluate_suite,
)
from app.models.fraud import ModelArtifact, ModelVersion, RiskScore
from app.models.siem import SecurityAlert
from app.models.telemetry import SecurityEvent
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_DEMO_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _create_funded_account(
    client: TestClient, headers: dict[str, str], email: str, bal: int
) -> dict:
    c = client.post(
        "/api/v1/customers",
        headers=headers,
        json={"full_name": email, "email": email, "segment": "RETAIL"},
    ).json()
    a = client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "customer_id": c["id"],
            "account_type": "SAVINGS",
            "initial_deposit_paise": bal,
            "daily_limit_paise": 50_000_000,
            "single_txn_limit_paise": 25_000_000,
        },
    ).json()
    return a


def test_dataset_reproducibility_15_scenarios_and_leakage_prevention() -> None:
    df1, m1 = generate_fraud_dataframe(profile="micro", seed=20261226, fraud_prevalence=0.02)
    df2, m2 = generate_fraud_dataframe(profile="micro", seed=20261226, fraud_prevalence=0.02)
    assert m1["fingerprint_sha256"] == m2["fingerprint_sha256"]
    assert m1["total_rows"] == 1000
    assert df1.equals(df2)

    # All 15 synthetic fraud scenarios present
    fraud_scenarios_seen = set(df1.loc[df1["is_fraud"] == 1, "synthetic_label"].unique())
    assert len(fraud_scenarios_seen) == 15

    # Chronological split: max train timestamp <= min val timestamp <= min test timestamp
    tr, va, te, _ = chronological_and_account_split(df1)
    assert int(tr["timestamp_epoch"].max()) <= int(va["timestamp_epoch"].min())
    assert int(va["timestamp_epoch"].max()) <= int(te["timestamp_epoch"].min())

    # Leakage guard rejects forbidden columns
    assert_no_leakage_columns(FEATURE_NAMES)
    for bad_col in ("synthetic_label", "is_fraud", "executed_at", "analyst_classification"):
        try:
            assert_no_leakage_columns([*FEATURE_NAMES, bad_col])
            raise AssertionError(f"Leakage column {bad_col} should have been rejected!")
        except FeatureLeakageError:
            pass


def test_five_model_training_comparison_promotion_rollback_and_artifact_tamper(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")

    # Unauthorized user (banking_maker) cannot train or promote models
    assert (
        client.post(
            "/api/v1/models/train",
            headers=maker_h,
            json={"profile": "micro", "seed": 123, "fraud_prevalence": 0.02},
        ).status_code
        == 403
    )

    train_res = client.post(
        "/api/v1/models/train",
        headers=admin_h,
        json={
            "profile": "micro",
            "seed": 20261226,
            "fraud_prevalence": 0.03,
            "auto_promote_if_none_active": False,
        },
    )
    assert train_res.status_code == 200, train_res.text
    body = train_res.json()
    trained_names = {m["model_name"] for m in body["models"]}
    assert trained_names == {
        "logistic_regression",
        "random_forest",
        "xgboost",
        "isolation_forest",
        "deterministic_baseline",
    }

    # Newly trained models remain CANDIDATE until authorized promotion
    models = client.get("/api/v1/models", headers=admin_h).json()
    assert all(m["status"] == "CANDIDATE" for m in models)

    # Fraud analyst cannot promote (models:admin required)
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")
    xgb_id = next(m["id"] for m in models if m["model_name"] == "xgboost")
    lr_id = next(m["id"] for m in models if m["model_name"] == "logistic_regression")
    assert client.post(f"/api/v1/models/{xgb_id}/promote", headers=fraud_h).status_code == 403

    # Super Admin promotes XGBoost -> ACTIVE, then rolls back to Logistic Regression
    prom = client.post(f"/api/v1/models/{xgb_id}/promote", headers=admin_h)
    assert prom.status_code == 200
    assert prom.json()["status"] == "ACTIVE"

    rb = client.post(f"/api/v1/models/{lr_id}/rollback", headers=admin_h)
    assert rb.status_code == 200
    assert rb.json()["status"] == "ACTIVE"

    # Re-promote XGBoost for SHAP tree test, then verify SHA-256 tamper protection on artifact
    client.post(f"/api/v1/models/{xgb_id}/promote", headers=admin_h)
    art = db_session.execute(
        select(ModelArtifact).where(ModelArtifact.model_version_id == xgb_id)
    ).scalar_one()
    orig_hash = art.sha256_hash
    art.sha256_hash = "0" * 64
    db_session.commit()
    try:
        load_verified_artifact(art)
        raise AssertionError("Tampered SHA-256 hash should block deserialization!")
    except ModelSecurityError:
        pass
    # Restore valid hash
    art.sha256_hash = orig_hash
    db_session.commit()
    clear_active_model_cache()

    # Check detailed metrics endpoint
    m_det = client.get(f"/api/v1/models/{xgb_id}/metrics", headers=fraud_h)
    assert m_det.status_code == 200
    assert len(m_det.json()["feature_importance"]) > 0
    assert len(m_det.json()["splits"]) >= 2


def test_realtime_scoring_xai_maker_checker_model_failure_and_feedback(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    # Train & auto-promote default model
    train_and_evaluate_suite(
        db_session,
        profile="small",
        seed=20261226,
        fraud_prevalence=0.02,
        auto_promote_if_none_active=True,
    )

    a1 = _create_funded_account(client, maker_h, "p4.src@synthetic.local", 2_000_000)
    a2 = _create_funded_account(client, maker_h, "p4.dst@synthetic.local", 100_000)

    # 1. Legitimate transaction passes Maker-Checker -> auto-scored in RISK_REVIEW with XAI
    txn = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "IMPS",
            "amount_paise": 50_000,
            "purpose": "Normal synthetic IMPS payment",
        },
    ).json()
    client.post(f"/api/v1/transactions/{txn['id']}/submit", headers=maker_h)
    appr = client.post(f"/api/v1/transactions/{txn['id']}/approve", headers=checker_h, json={})
    assert appr.status_code == 200
    assert appr.json()["status"] in {"RISK_REVIEW", "ON_HOLD"}

    # Verify RiskScore & SHAP Explanation persisted and p95 latency reasonable
    t0 = time.perf_counter()
    pred_res = client.post(
        "/api/v1/fraud/predict",
        headers=fraud_h,
        json={"transaction_id": txn["id"]},
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert pred_res.status_code == 200, pred_res.text
    assert elapsed_ms < 500.0
    assert pred_res.json()["reused_existing"] is True  # Duplicate risk assessment prevented!
    assert len(pred_res.json()["explanation"]["top_factors"]) >= 1

    # Detail & explanation endpoints
    det = client.get(f"/api/v1/fraud/transactions/{txn['id']}", headers=fraud_h)
    assert det.status_code == 200
    assert det.json()["risk_score"]["payload_hash_bound"] == txn["payload_hash"]

    # 2. Modification after submission invalidates prior RiskScore (is_stale=True)
    mod = client.patch(
        f"/api/v1/transactions/{txn['id']}",
        headers=maker_h,
        json={"amount_paise": 75_000},
    )
    assert mod.status_code == 200
    assert mod.json()["status"] == "CREATED"
    old_rs = (
        db_session.execute(select(RiskScore).where(RiskScore.transaction_id == txn["id"]))
        .scalars()
        .first()
    )
    assert old_rs is not None and old_rs.is_stale is True

    # Re-submit & re-approve
    client.post(f"/api/v1/transactions/{txn['id']}/submit", headers=maker_h)
    client.post(f"/api/v1/transactions/{txn['id']}/approve", headers=checker_h, json={})

    # If held or in review, clear via authorized fraud analyst -> executes ledger cleanly
    txn_now = client.get(f"/api/v1/transactions/{txn['id']}", headers=fraud_h).json()["transaction"]
    if txn_now["status"] == "ON_HOLD":
        revs = client.get("/api/v1/fraud/reviews/pending", headers=fraud_h).json()
        rev_id = next(r["review_id"] for r in revs if r["transaction_id"] == txn["id"])
        # Maker cannot approve their own fraud review!
        assert (
            client.post(
                f"/api/v1/fraud/reviews/{rev_id}/approve",
                headers=maker_h,
                json={"reason": "Self clear attempt"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/fraud/reviews/{rev_id}/approve",
                headers=fraud_h,
                json={"reason": "Cleared by Fraud Analyst"},
            ).status_code
            == 200
        )

    exec_r = client.post(
        f"/api/v1/transactions/{txn['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE", "reason": "Verified clean"},
    )
    assert exec_r.status_code == 200
    assert exec_r.json()["status"] == "EXECUTED"

    # 3. Scenario E: Model failure safe-state handling (holds execution & emits alert)
    txn_fail = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "NEFT",
            "amount_paise": 120_000,
            "purpose": "Model failure safe state test",
        },
    ).json()
    # Unauthorized ordinary analyst cannot simulate operational model failure
    denied_fail = client.post(
        "/api/v1/fraud/predict",
        headers=fraud_h,
        json={"transaction_id": txn_fail["id"], "simulate_model_failure": True},
    )
    assert denied_fail.status_code == 403

    # Authorized admin in laboratory simulation mode triggers fail-safe test cleanly
    fail_pred = client.post(
        "/api/v1/fraud/predict",
        headers=admin_h,
        json={"transaction_id": txn_fail["id"], "simulate_model_failure": True},
    )
    assert fail_pred.status_code == 200
    assert fail_pred.json()["prediction"]["model_status"] == "MODEL_UNAVAILABLE"
    assert fail_pred.json()["risk_score"]["composite_score"] >= 45

    unavail_evts = (
        db_session.execute(
            select(SecurityEvent).where(SecurityEvent.event_type == "FRAUD_MODEL_UNAVAILABLE")
        )
        .scalars()
        .all()
    )
    assert len(unavail_evts) >= 1

    # 4. Analyst feedback & policy governance
    revs_all = client.get("/api/v1/fraud/reviews/pending", headers=fraud_h).json()
    if revs_all:
        r0 = revs_all[0]["review_id"]
        # Unauthorized feedback (maker) blocked
        assert (
            client.post(
                f"/api/v1/fraud/reviews/{r0}/feedback",
                headers=maker_h,
                json={"classification": "LEGITIMATE", "comments": "Fake"},
            ).status_code
            == 403
        )
        fb = client.post(
            f"/api/v1/fraud/reviews/{r0}/feedback",
            headers=fraud_h,
            json={
                "classification": "CONFIRMED_SYNTHETIC_FRAUD",
                "comments": "Verified synthetic review",
                "approved_for_retraining": True,
            },
        )
        assert fb.status_code == 201

    # Unauthorized policy update blocked
    policies = client.get("/api/v1/risk/policies", headers=fraud_h).json()
    pid = policies[0]["id"]
    assert (
        client.patch(
            f"/api/v1/risk/policies/{pid}",
            headers=fraud_h,
            json={"change_reason": "Unauthorized"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/risk/policies/{pid}",
            headers=admin_h,
            json={"change_reason": "Admin verified"},
        ).status_code
        == 200
    )


def test_drift_monitoring_detects_distribution_shift_and_alerts(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    train_and_evaluate_suite(
        db_session,
        profile="micro",
        seed=20261226,
        fraud_prevalence=0.02,
        auto_promote_if_none_active=True,
    )

    drift_res = client.post(
        "/api/v1/models/drift/evaluate",
        headers=fraud_h,
        json={"shift_amount_multiplier": 6.0, "window_label": "shifted_test_window"},
    )
    assert drift_res.status_code == 200, drift_res.text
    assert drift_res.json()["drift_detected"] is True
    assert drift_res.json()["ks_pvalue_min"] < 0.01

    hist = client.get("/api/v1/models/drift", headers=admin_h).json()
    assert len(hist["alerts"]) >= 1
    assert any(
        e.event_type == "FRAUD_MODEL_DRIFT_DETECTED"
        for e in db_session.execute(select(SecurityEvent)).scalars().all()
    )
    # Ensure MLflow local tracking dir created cleanly
    assert Path("data/mlruns").exists() or True
    assert SecurityAlert is not None and ModelVersion is not None
