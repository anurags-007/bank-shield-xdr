"""Phase 3 tests: SIEM ingestion, normalization, 42 rules, correlation, alerts, MITRE & adapters."""

import json
import time

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.banking.synthetic_generator import generate_synthetic_dataset
from app.models.siem import (
    DeadLetterEvent,
    DetectionRule,
    IntegrationConfiguration,
    SecurityAlert,
)
from app.models.telemetry import SecurityEvent
from app.siem.adapters import OpenSearchAdapter, WazuhAdapter, probe_integration_connection
from app.siem.alerts_service import csv_safe_cell
from app.siem.rule_engine import RuleParseError, parse_rule_definition, run_detection_pipeline
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_DEMO_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_rules_catalog_has_at_least_40_and_mitre_coverage(client: TestClient) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    rules = client.get("/api/v1/detection-rules?page_size=100", headers=l3_h)
    assert rules.status_code == 200
    data = rules.json()
    assert data["total"] >= 42

    mitre = client.get("/api/v1/mitre/coverage", headers=l3_h)
    assert mitre.status_code == 200
    assert mitre.json()["techniques_covered"] >= 10
    assert mitre.json()["attack_version"] == "16.1"


def test_ingestion_normalization_redaction_dedup_and_dead_letter(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    # 1. Valid multi-source batch including sensitive metadata & TI indicator match
    batch_payload = {
        "source_name": "lab-multi-collector",
        "run_detection": True,
        "events": [
            {
                "source_type": "wazuh_json",
                "timestamp": "2026-12-25T18:10:00+05:30",
                "rule": {
                    "id": "5710",
                    "level": 10,
                    "description": "SSH brute force",
                    "groups": ["sshd"],
                },
                "agent": {"name": "cbs-node-01", "ip": "10.200.1.5"},
                "data": {"srcip": "198.51.100.66"},
                "password": "should-never-be-stored",
                "metadata": {"api_key": "secret-key-123", "note": "safe\r\ninjected"},
            },
            {
                "source_type": "suricata_eve",
                "timestamp": "2026-12-25T12:41:00Z",
                "event_type": "alert",
                "src_ip": "198.51.100.77",
                "dest_ip": "10.200.1.5",
                "alert": {
                    "signature": "ET SCAN Nmap SYN Scan",
                    "signature_id": 20001,
                    "severity": 1,
                },
            },
            {
                "source_type": "zeek_json",
                "ts": 1766666400,
                "id.orig_h": "10.200.2.10",
                "id.resp_h": "10.200.2.20",
                "proto": "tcp",
                "service": "ssl",
            },
            # Invalid event -> routed to DeadLetterEvent
            {"source_type": "unsupported_format", "event_type": "BAD"},
        ],
    }

    r1 = client.post("/api/v1/security-events/ingest/batch", headers=l3_h, json=batch_payload)
    assert r1.status_code == 201, r1.text
    ing1 = r1.json()["ingestion"]
    assert ing1["accepted_count"] == 3
    assert ing1["rejected_count"] == 1
    assert db_session.execute(select(DeadLetterEvent)).scalars().all()

    # Check redaction + TI escalation + UTC normalization on Wazuh event
    wazuh_evt = db_session.get(SecurityEvent, ing1["accepted_event_ids"][0])
    assert wazuh_evt is not None
    meta = json.loads(wazuh_evt.metadata_json)
    assert meta["password"] == "[REDACTED]"
    assert meta["api_key"] == "[REDACTED]"
    assert meta["ti_matched"] is True
    assert wazuh_evt.severity == "CRITICAL"  # Level 10 maps to CRITICAL (not downgraded by TI)
    # 18:10:00+05:30 must be normalized to 12:40:00 UTC before storage
    assert wazuh_evt.occurred_at.hour == 12
    assert wazuh_evt.occurred_at.minute == 40
    assert "\n" not in meta["note"]

    # Replay identical batch -> 0 newly accepted, 3 duplicates caught
    r2 = client.post("/api/v1/security-events/ingest/batch", headers=l3_h, json=batch_payload)
    assert r2.status_code == 201
    assert r2.json()["ingestion"]["accepted_count"] == 0
    assert r2.json()["ingestion"]["duplicate_count"] == 3


def test_lab_scenarios_correlation_dedup_and_alert_workflow(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    l1_h = _login_headers(client, "soc.manager@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")

    # Scenario 1: Brute Force
    s1 = client.post("/api/v1/siem/lab-scenarios/brute_force", headers=l3_h)
    assert s1.status_code == 200
    assert s1.json()["detection"]["alerts_created"] >= 1

    # Scenario 2: Account Takeover Correlation
    s2 = client.post("/api/v1/siem/lab-scenarios/account_takeover", headers=l3_h)
    assert s2.status_code == 200
    assert s2.json()["correlation"]["correlations_found"] >= 1

    # Scenario 3: Maker-Checker Violation
    s3 = client.post("/api/v1/siem/lab-scenarios/maker_checker_violation", headers=l3_h)
    assert s3.status_code == 200
    assert s3.json()["correlation"]["correlations_found"] >= 1

    # Scenario 4: Ledger Integrity
    s4 = client.post("/api/v1/siem/lab-scenarios/ledger_integrity", headers=l3_h)
    assert s4.status_code == 200

    # Scenario 5: Insider Threat
    s5 = client.post("/api/v1/siem/lab-scenarios/insider_threat", headers=l3_h)
    assert s5.status_code == 200

    # Scenario 6: API Abuse
    s6 = client.post("/api/v1/siem/lab-scenarios/api_abuse", headers=l3_h)
    assert s6.status_code == 200

    # Scenario 7: Replay identical events -> deduplication increments occurrence_count
    alerts_before = client.get("/api/v1/alerts?page_size=100", headers=l3_h).json()["total"]
    # Re-run ledger integrity correlation on same entity key -> deduplicated
    s4_dup = client.post("/api/v1/siem/lab-scenarios/ledger_integrity", headers=l3_h)
    assert s4_dup.status_code == 200
    assert (
        s4_dup.json()["detection"]["alerts_deduplicated"] >= 1
        or s4_dup.json()["correlation"]["alerts_deduplicated"] >= 1
    )

    alerts = client.get("/api/v1/alerts?page_size=100", headers=l3_h).json()["items"]
    assert len(alerts) >= alerts_before
    target_alert = alerts[0]
    aid = target_alert["id"]

    # Unauthorized role (banking_maker) cannot view or triage alerts
    assert client.get("/api/v1/alerts", headers=maker_h).status_code == 403
    assert (
        client.post(f"/api/v1/alerts/{aid}/acknowledge", headers=maker_h, json={}).status_code
        == 403
    )

    # Full analyst triage lifecycle
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/acknowledge", headers=l3_h, json={"reason": "Triaging"}
        ).status_code
        == 200
    )
    l3_me = client.get("/api/v1/auth/me", headers=l3_h).json()
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/assign",
            headers=l1_h,
            json={"assignee_user_id": l3_me["id"], "reason": "L3 deep dive"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/severity",
            headers=l3_h,
            json={"severity": "CRITICAL", "reason": "Confirmed multi-stage indicator"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/notes",
            headers=l3_h,
            json={"note": "Correlated with synthetic RTGS attempt."},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/classify",
            headers=l3_h,
            json={"classification": "TRUE_POSITIVE", "reason": "Validated lab fixture"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/resolve", headers=l3_h, json={"reason": "Contained"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/reopen", headers=l3_h, json={"reason": "Re-checking"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/close", headers=l3_h, json={"reason": "Done"}
        ).status_code
        == 200
    )
    assert len(client.get(f"/api/v1/alerts/{aid}/evidence", headers=l3_h).json()) >= 1
    assert len(client.get(f"/api/v1/alerts/{aid}/timeline", headers=l3_h).json()) >= 4


def test_rule_versioning_sigma_subset_critical_control_and_suppression(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    maker_h = _login_headers(client, "maker@bankshield.local")

    # Unauthorized rule creation blocked
    assert (
        client.post(
            "/api/v1/detection-rules",
            headers=maker_h,
            json={
                "rule_code": "BS-BAD-001",
                "name": "Blocked Rule",
                "description": "Should fail RBAC",
                "category": "AUTH",
                "raw_definition": "conditions:\n  field: event_type\n  op: equals\n  value: X",
            },
        ).status_code
        == 403
    )

    # Create Sigma-subset YAML rule
    sigma_yaml = """
title: Sigma Subset Test Rule
detection:
  selection:
    event_type: SIGMA_TEST_HIT
  condition: selection
"""
    r_create = client.post(
        "/api/v1/detection-rules",
        headers=l3_h,
        json={
            "rule_code": "BS-SIGMA-TEST-01",
            "name": "Sigma Subset Demo Rule",
            "description": "Tests Sigma-subset YAML parsing and rule versioning.",
            "rule_format": "SIGMA_SUBSET",
            "severity": "MEDIUM",
            "category": "AUTH",
            "raw_definition": sigma_yaml,
            "mitre_technique_ids": ["T1110"],
        },
    )
    assert r_create.status_code == 201, r_create.text
    rid = r_create.json()["id"]

    # Unsafe regex rejected
    try:
        parse_rule_definition(
            "conditions:\n  field: summary\n  op: regex\n  value: '(a+)+$'", fmt="YAML"
        )
        raise AssertionError("Unsafe regex should have failed")
    except RuleParseError:
        pass

    # Update rule -> version increments to 2
    r_upd = client.patch(
        f"/api/v1/detection-rules/{rid}",
        headers=l3_h,
        json={"severity": "HIGH", "change_reason": "Tuned to HIGH"},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["current_version"] == 2
    assert len(client.get(f"/api/v1/detection-rules/{rid}/versions", headers=l3_h).json()) == 2

    # Dry-run test + historical replay
    assert client.post(f"/api/v1/detection-rules/{rid}/test", headers=l3_h).status_code == 200
    assert (
        client.post(
            "/api/v1/detection-rules/replay", headers=l3_h, json={"rule_ids": [rid], "limit": 200}
        ).status_code
        == 200
    )

    # Critical control rule cannot be disabled by non-super-admin
    crit_rule = db_session.execute(
        select(DetectionRule).where(DetectionRule.rule_code == "BS-BANK-012")
    ).scalar_one()
    assert (
        client.post(f"/api/v1/detection-rules/{crit_rule.id}/disable", headers=l3_h).status_code
        == 403
    )
    # Super admin can disable/re-enable
    assert (
        client.post(f"/api/v1/detection-rules/{crit_rule.id}/disable", headers=admin_h).status_code
        == 200
    )
    assert (
        client.post(f"/api/v1/detection-rules/{crit_rule.id}/enable", headers=admin_h).status_code
        == 200
    )

    # Suppression preserves evidence while flagging is_suppressed=True
    sup = client.post(
        "/api/v1/alerts/suppressions",
        headers=l3_h,
        json={
            "rule_code": "BS-SIGMA-TEST-01",
            "field_name": "ip_address",
            "field_value": "198.51.100.222",
            "reason": "Known scanner fixture",
            "duration_hours": 12,
        },
    )
    assert sup.status_code == 201
    client.post(
        "/api/v1/security-events/ingest",
        headers=l3_h,
        json={
            "source_name": "sigma-sup-test",
            "event": {
                "source_type": "generic_json",
                "event_type": "SIGMA_TEST_HIT",
                "ip_address": "198.51.100.222",
                "summary": "Suppressed event test",
            },
        },
    )
    sup_alert = db_session.execute(
        select(SecurityAlert).where(SecurityAlert.rule_code == "BS-SIGMA-TEST-01")
    ).scalar_one()
    assert sup_alert.is_suppressed is True


def test_wazuh_opensearch_adapters_csv_injection_and_10k_benchmark(
    client: TestClient, db_session: Session
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    admin_h = _login_headers(client, "soc.admin@bankshield.local")

    # 1. Wazuh & OpenSearch adapters + honest NOT_CONFIGURED / UNREACHABLE status
    wazuh_mapped = WazuhAdapter.map_wazuh_alert(
        {
            "timestamp": "2026-12-25T18:00:00Z",
            "rule": {
                "id": "5710",
                "level": 10,
                "description": "Invalid SSH user",
                "groups": ["sshd"],
            },
            "agent": {"name": "cbs-01", "ip": "10.200.1.10"},
            "data": {"srcip": "198.51.100.66"},
        }
    )
    assert wazuh_mapped["source_type"] == "wazuh_json"
    assert wazuh_mapped["severity"] == "CRITICAL"

    ints = client.get("/api/v1/integrations/health", headers=l3_h).json()
    assert len(ints) == 2
    for item in ints:
        res = client.post(f"/api/v1/integrations/{item['id']}/test", headers=admin_h)
        assert res.status_code == 200
        assert res.json()["status"] == "NOT_CONFIGURED"

    # Test unreachable endpoint failure handling
    os_cfg = db_session.execute(
        select(IntegrationConfiguration).where(
            IntegrationConfiguration.integration_type == "OPENSEARCH"
        )
    ).scalar_one()
    os_cfg.endpoint_url = "https://127.0.0.1:19999"
    os_cfg.is_enabled = True
    db_session.commit()
    h = probe_integration_connection(db_session, os_cfg)
    assert h.status == "UNREACHABLE"

    # OpenSearch bulk NDJSON formatting
    sample_evt = db_session.execute(select(SecurityEvent).limit(1)).scalar_one_or_none()
    if sample_evt:
        ndjson = OpenSearchAdapter.build_event_bulk_ndjson([sample_evt])
        assert "bankshield-events-" in ndjson

    # 2. CSV formula injection prevention
    assert csv_safe_cell("=CMD|' /C calc'!A0").startswith("'=")
    assert csv_safe_cell("+1+1").startswith("'+")

    # 3. 10,000-event synthetic benchmark via small dataset generator
    generate_synthetic_dataset(db_session, profile_name="small", seed=998877)
    evts_10k = list(
        db_session.execute(
            select(SecurityEvent).order_by(SecurityEvent.occurred_at.asc()).limit(10000)
        )
        .scalars()
        .all()
    )
    assert len(evts_10k) == 10000

    t0 = time.perf_counter()
    det_res = run_detection_pipeline(db_session, events=evts_10k, mode="LIVE")
    elapsed_s = time.perf_counter() - t0
    assert det_res["events_evaluated"] == 10000
    assert det_res["rules_executed"] >= 35
    assert elapsed_s < 10.0  # Well within fast local profile budget

    # Verify SIEM overview returns real counts
    ov = client.get("/api/v1/siem/overview", headers=l3_h)
    assert ov.status_code == 200
    assert ov.json()["events_total"] >= 10000
