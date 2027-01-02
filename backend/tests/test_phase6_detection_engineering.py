"""Phase 6 Detection Engineering, Boolean Sigma Compiler, Rust Parity & Rule Analytics Tests."""

import json
from pathlib import Path

import bankshield_rust_engine as bsx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.security_analytics.entity_risk_and_rules import ensure_phase6_mitre_and_rules
from app.siem.rule_engine import evaluate_condition, parse_rule_definition
from app.siem.rules_catalog import ensure_default_rules
from app.siem.rules_catalog_v2 import ADVANCED_RULES_SPEC
from tests.conftest import TEST_DEMO_PASSWORD


def test_sigma_boolean_compiler_all_files_and_positive_negative_fixtures() -> None:
    sigma_dir = Path(__file__).resolve().parents[2] / "detection-rules" / "sigma"
    yml_files = sorted(sigma_dir.glob("*.yml"))
    assert len(yml_files) >= 7

    compiled_map = {}
    for yf in yml_files:
        parsed = parse_rule_definition(yf.read_text(encoding="utf-8"), fmt="YAML")
        compiled_map[yf.name] = parsed["conditions"]
        # Verify every Sigma file compiles safely under Rust linear engine too
        assert bsx.compile_rules_json(
            json.dumps([{"rule_code": yf.stem, "conditions": parsed["conditions"]}])
        ).rule_count == 1

    # PowerShell: selection matches, filter_benign suppresses false positive
    ps_cond = compiled_map["sigma_powershell_encoded.yml"]
    assert evaluate_condition(
        {
            "source_type": "windows_event_log",
            "summary": "powershell.exe -EncodedCommand SQBFAFgA",
        },
        ps_cond,
    )
    assert not evaluate_condition(
        {
            "source_type": "windows_event_log",
            "summary": "powershell.exe -EncodedCommand BankShieldHealthCheckSigned",
        },
        ps_cond,
    )

    # Credential access: contains|all requires BOTH lsass AND dump
    cred_cond = compiled_map["sigma_credential_access.yml"]
    assert evaluate_condition({"summary": "procdump targeting lsass_sim_dump"}, cred_cond)
    assert not evaluate_condition({"summary": "lsass normal health check"}, cred_cond)

    # Defender OR condition
    def_cond = compiled_map["sigma_defender_tamper.yml"]
    assert evaluate_condition({"event_type": "WIN_EVENT_5001", "summary": "disabled"}, def_cond)
    assert evaluate_condition(
        {"event_type": "WIN_EVENT_1", "summary": "Stop-Service WinDefend"}, def_cond
    )
    assert not evaluate_condition(
        {"event_type": "WIN_EVENT_1", "summary": "service started"}, def_cond
    )

    # ReDoS-prone Sigma |re MUST be rejected cleanly
    bad_sigma = """
detection:
  selection:
    summary|re: "(a+)+"
  condition: selection
"""
    try:
        parse_rule_definition(bad_sigma, fmt="YAML")
        raise AssertionError("Expected ReDoS Sigma rejection")
    except ValueError as exc:
        assert "ReDoS" in str(exc) or "Nested quantifier" in str(exc)


def test_100_catalog_rules_compile_in_rust_and_analytics_endpoint(
    client, db_session: Session
) -> None:
    res1 = ensure_default_rules(db_session)
    ensure_phase6_mitre_and_rules(db_session)
    db_session.commit()
    assert res1["total_catalog"] == 58  # 42 Phase 3 + 16 Phase 6v2

    # Compile all seeded rules (42 + 42 + 16 = 100) into Rust engine at once
    from app.models.siem import DetectionRule

    all_rules = db_session.execute(select(DetectionRule)).scalars().all()
    assert len(all_rules) == 100
    payload = [
        {"rule_code": r.rule_code, "conditions": json.loads(r.conditions_json)} for r in all_rules
    ]
    compiled_rs = bsx.compile_rules_json(json.dumps(payload))
    assert compiled_rs.rule_count == 100

    pw = TEST_DEMO_PASSWORD
    adm_tok = client.post(
        "/api/v1/auth/login", json={"email": "soc.admin@bankshield.local", "password": pw}
    ).json()["access_token"]
    adm_hdr = {"Authorization": f"Bearer {adm_tok}"}

    # Ingest benign + attack events triggering BS-ADV rules
    r_ing = client.post(
        "/api/v1/security-events/ingest",
        headers=adm_hdr,
        json={
            "source_name": "phase6-sigma-test",
            "event": {
                "source_type": "windows_event_log",
                "event_type": "WIN_EVENT_5001",
                "category": "ENDPOINT",
                "severity": "CRITICAL",
                "hostname": "HOST-P6",
                "summary": "Windows Defender real-time protection disabled",
            },
            "run_detection": True,
        },
    )
    assert r_ing.status_code == 201
    assert r_ing.json()["detection"]["alerts_created"] >= 1

    # Query per-rule analytics summary
    r_an = client.get("/api/v1/detection-rules/analytics/summary", headers=adm_hdr)
    assert r_an.status_code == 200
    assert r_an.json()["rules_count"] == 100
    assert len(ADVANCED_RULES_SPEC) == 16
