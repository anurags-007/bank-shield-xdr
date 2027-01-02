"""BANK-SHIELD XDR v2.2 Distributed Platform, OCSF, OpenSearch, Multi-Tenancy & Worker Tests."""

from __future__ import annotations

import json
import os
import secrets

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import create_access_token, hash_password, hash_token, utc_now
from app.distributed.opensearch_store import (
    build_daily_index_name,
    build_ism_lifecycle_policy,
    build_org_scoped_search_query,
    enqueue_or_index_events,
    flush_opensearch_outbox,
    get_opensearch_status,
)
from app.models.distributed import SearchIndexOutbox
from app.models.endpoint_telemetry import EndpointAgent
from app.models.iam import Organization, Role, User, UserRole, UserSession
from app.models.telemetry import SecurityEvent
from app.siem.rust_bridge import get_rust_engine_info


def _make_org_user_headers(
    db: Session,
    *,
    org_id: str,
    email: str,
    role_name: str = "soc_analyst_l3",
) -> tuple[User, dict[str, str]]:
    if db.get(Organization, org_id) is None:
        db.add(
            Organization(
                id=org_id,
                slug=org_id.lower(),
                name=f"Org {org_id}",
                status="ACTIVE",
                plan_tier="ENTERPRISE_LAB",
                retention_days=90,
            )
        )
        db.flush()

    user = User(
        org_id=org_id,
        email=email,
        full_name=f"Operator {org_id}",
        password_hash=hash_password("StrongTestPwd!" + secrets.token_hex(6)),
        is_active=True,
        mfa_enabled=True,
    )
    db.add(user)
    db.flush()

    role = db.query(Role).filter(Role.name == role_name).one()
    db.add(UserRole(user_id=user.id, role_id=role.id))
    db.flush()

    from app.core.rbac import get_user_roles_and_permissions, invalidate_rbac_cache

    invalidate_rbac_cache(user.id)
    roles, perms = get_user_roles_and_permissions(db, user.id)
    now = utc_now()
    from datetime import timedelta

    sess = UserSession(
        user_id=user.id,
        refresh_token_hash=hash_token(secrets.token_urlsafe(32)),
        token_family_id=secrets.token_hex(16),
        ip_address="127.0.0.1",
        user_agent="pytest-v22",
        is_revoked=False,
        expires_at=now + timedelta(hours=2),
        created_at=now,
        last_seen_at=now,
    )
    db.add(sess)
    db.flush()
    tok = create_access_token(
        subject=user.id,
        email=user.email,
        session_id=sess.id,
        roles=roles,
        permissions=sorted(perms),
        mfa_verified=True,
    )
    db.commit()
    return user, {"Authorization": f"Bearer {tok}"}


def test_rust_v22_ocsf_and_detection_worker_pool() -> None:
    import bankshield_rust_engine as bsx  # type: ignore[import-not-found]

    info = get_rust_engine_info()
    assert info["engine_version"] == "2.2.0-rust"
    assert info["abi_version"] == 3

    sources = [
        ("windows_event_log", 2001),
        ("sysmon", 1007),
        ("linux_auth", 3002),
        ("linux_auditd", 1007),
        ("wazuh_json", 2001),
        ("suricata_eve", 4001),
        ("zeek_json", 4001),
        ("firewall_log", 4001),
        ("dns_log", 4003),
        ("identity_provider", 3002),
        ("banking_audit", 6003),
    ]
    raw_batch = [
        {
            "org_id": "org-alpha",
            "agent_id": "ag-alpha-1",
            "source_type": s,
            "source_name": f"src-{s}",
            "event_type": "TEST_EVENT",
            "severity": "HIGH",
            "summary": f"OCSF smoke {s}",
            "metadata": {"secret": "topsecret"},
        }
        for s, _ in sources
    ]
    norm_list = json.loads(
        bsx.normalize_ocsf_events_batch_json(
            json.dumps(raw_batch), "fallback", "2027-01-02T00:00:00Z"
        )
    )
    assert len(norm_list) == len(sources)
    for item, (_s, expected_class) in zip(norm_list, sources, strict=True):
        assert item["schema_version"] == "2.2-ocsf"
        assert item["org_id"] == "org-alpha"
        assert item["ocsf"]["metadata"]["version"] == "1.3.0"
        assert item["ocsf"]["class_uid"] == expected_class
        assert item["metadata"]["secret"] == "[REDACTED]"

    # Distributed Rust worker pool: late-arrival, checkpoint recovery, hot rule reload
    rules = json.dumps(
        [
            {
                "rule_code": "R-CRIT",
                "conditions": {"field": "severity", "op": "equals", "value": "CRITICAL"},
            }
        ]
    )
    worker = bsx.DetectionWorkerHandle("worker-py-1", rules, 300, 30)
    res1 = json.loads(
        worker.evaluate_batch_json(
            json.dumps(
                [
                    {
                        "org_id": "org-alpha",
                        "event_id": "e1",
                        "event_type": "BRUTE_FORCE",
                        "severity": "CRITICAL",
                        "ip_address": "10.1.1.1",
                        "timestamp_epoch_s": 2000,
                    }
                ]
            )
        )
    )
    assert res1["watermark_epoch_s"] == 2000
    assert len(res1["alerts_emitted"]) == 1

    # Duplicate event for org-alpha suppressed; identical IP in org-beta isolated & emitted
    res2 = json.loads(
        worker.evaluate_batch_json(
            json.dumps(
                [
                    {
                        "org_id": "org-alpha",
                        "event_id": "e1-dup",
                        "event_type": "BRUTE_FORCE",
                        "severity": "CRITICAL",
                        "ip_address": "10.1.1.1",
                        "timestamp_epoch_s": 1990,
                    },
                    {
                        "org_id": "org-beta",
                        "event_id": "e2",
                        "event_type": "BRUTE_FORCE",
                        "severity": "CRITICAL",
                        "ip_address": "10.1.1.1",
                        "timestamp_epoch_s": 1995,
                    },
                    {
                        "org_id": "org-beta",
                        "event_id": "e-too-old",
                        "event_type": "BRUTE_FORCE",
                        "severity": "CRITICAL",
                        "ip_address": "10.1.1.2",
                        "timestamp_epoch_s": 1900,
                    },
                ]
            )
        )
    )
    assert res2["late_events_accepted"] == 2
    assert res2["late_events_dropped"] == 1
    assert res2["dedup_suppressed"] == 1
    assert len(res2["alerts_emitted"]) == 1
    assert res2["alerts_emitted"][0]["org_id"] == "org-beta"

    chk_json = worker.export_checkpoint_json()
    worker2 = bsx.DetectionWorkerHandle("worker-py-2", rules, 300, 30)
    worker2.restore_checkpoint_json(chk_json)
    assert worker2.reload_rules_json(rules) == 2
    h = json.loads(worker2.health_metrics_json())
    assert h["rule_cache_version"] == 2
    worker2.shutdown()


def test_cross_tenant_isolation_and_spoof_blocking(client: TestClient, db_session: Session) -> None:
    _, hdr_alpha = _make_org_user_headers(
        db_session, org_id="org-alpha", email="alpha@bankshield.local", role_name="soc_analyst_l3"
    )
    _, hdr_beta = _make_org_user_headers(
        db_session, org_id="org-beta", email="beta@bankshield.local", role_name="soc_analyst_l3"
    )
    _, hdr_admin_alpha = _make_org_user_headers(
        db_session,
        org_id="org-alpha",
        email="admin.alpha@bankshield.local",
        role_name="super_admin",
    )

    # 1. Alpha admin ingests event; Alpha analyst creates saved search + incident
    ing_resp = client.post(
        "/api/v1/security-events/ingest",
        headers=hdr_admin_alpha,
        json={
            "source_name": "alpha-fw",
            "event": {
                "source_type": "suricata_eve",
                "event_type": "SURICATA_ALERT_SQLI",
                "severity": "HIGH",
                "summary": "Alpha confidential perimeter alert",
                "ip_address": "198.51.100.44",
            },
            "run_detection": False,
        },
    )
    assert ing_resp.status_code == 201
    alpha_event_id = ing_resp.json()["ingestion"]["accepted_event_ids"][0]

    inc_resp = client.post(
        "/api/v1/incidents",
        headers=hdr_alpha,
        json={
            "title": "Alpha Restricted Incident",
            "category": "INTRUSION",
            "severity": "HIGH",
            "primary_entity_type": "IP",
            "primary_entity_id": "198.51.100.44",
            "summary": "Alpha confidential incident",
        },
    )
    assert inc_resp.status_code == 201
    alpha_inc_id = inc_resp.json()["id"]

    hunt_resp = client.post(
        "/api/v1/distributed/saved-searches",
        headers=hdr_alpha,
        json={"name": "Alpha Hunt", "query_params": {"q": "SQLI"}},
    )
    assert hunt_resp.status_code == 201

    # 2. Beta cannot see Alpha's event, search, saved hunt, or incident
    ev_list_beta = client.get("/api/v1/security-events", headers=hdr_beta)
    assert ev_list_beta.status_code == 200
    assert all(e["id"] != alpha_event_id for e in ev_list_beta.json()["items"])

    ev_detail_beta = client.get(f"/api/v1/security-events/{alpha_event_id}", headers=hdr_beta)
    assert ev_detail_beta.status_code == 404

    inc_detail_beta = client.get(f"/api/v1/incidents/{alpha_inc_id}", headers=hdr_beta)
    assert inc_detail_beta.status_code == 404

    hunts_beta = client.get("/api/v1/distributed/saved-searches", headers=hdr_beta)
    assert hunts_beta.status_code == 200 and len(hunts_beta.json()) == 0

    search_beta = client.post(
        "/api/v1/distributed/search/events", headers=hdr_beta, json={"query": "Alpha"}
    )
    assert search_beta.status_code == 200
    assert search_beta.json()["total"] == 0

    # 3. Beta attempting to spoof X-Organization-ID -> 403 TENANT_BOUNDARY_VIOLATION
    spoof_resp = client.get(
        "/api/v1/security-events",
        headers={**hdr_beta, "X-Organization-ID": "org-alpha"},
    )
    assert spoof_resp.status_code == 403
    assert "TENANT_BOUNDARY_VIOLATION" in spoof_resp.text

    # 4. Agent bound to org-alpha cannot spoof org-beta in batch ingest
    tok_resp = client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=hdr_admin_alpha,
        json={"agent_id_hint": "ag-alpha-only", "ttl_minutes": 15},
    )
    assert tok_resp.status_code == 201
    enr_resp = client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_token": tok_resp.json()["enrollment_token"],
            "agent_id": "ag-alpha-only",
            "hostname": "alpha-win-01",
            "os_family": "WINDOWS",
        },
    )
    assert enr_resp.status_code == 200
    ag_cred = enr_resp.json()["agent_credential"]

    spoof_agent_ingest = client.post(
        "/api/v1/security-events/ingest/batch",
        headers={"Authorization": f"Bearer {ag_cred}"},
        json={
            "source_name": "ag-alpha-only",
            "events": [
                {
                    "org_id": "org-beta",
                    "source_type": "windows_event_log",
                    "event_type": "LOGON",
                    "summary": "Cross-org spoof from alpha agent",
                }
            ],
        },
    )
    assert spoof_agent_ingest.status_code == 403

    # Verify DB shows agent belongs strictly to org-alpha and beta cannot list it
    ag_row = db_session.query(EndpointAgent).filter(EndpointAgent.agent_id == "ag-alpha-only").one()
    assert ag_row.org_id == "org-alpha"
    assert client.get("/api/v1/agents/ag-alpha-only", headers=hdr_beta).status_code == 404


def test_opensearch_design_and_outbox_recovery(client: TestClient, db_session: Session) -> None:
    idx = build_daily_index_name("org-Alpha_01", prefix="bsx-events")
    assert idx.startswith("bsx-events-org-alpha-01-")
    ism = build_ism_lifecycle_policy(retention_days=90)
    assert len(ism["policy"]["states"]) == 3

    dsl = build_org_scoped_search_query(org_id="org-alpha", query_text="brute force", size=999)
    assert dsl["size"] == 200  # capped safely
    assert dsl["timeout"] == "5s"
    assert {"term": {"org_id": "org-alpha"}} in dsl["query"]["bool"]["filter"]

    # Profile A default: OpenSearch NOT_CONFIGURED, SQL fallback active
    st = get_opensearch_status(db_session)
    assert st["state"] == "NOT_CONFIGURED"
    assert st["backend"] == "LOCAL_SQL_FALLBACK"

    # Simulate outage outbox queueing and verify outbox recovery count when OpenSearch is offline
    os.environ["OPENSEARCH_URL"] = "http://127.0.0.1:19299"
    get_settings.cache_clear()
    try:
        ev = SecurityEvent(
            org_id="org-alpha",
            schema_version="2.2-ocsf",
            event_type="OUTBOX_TEST",
            category="SECURITY",
            severity="MEDIUM",
            ip_address="127.0.0.1",
            correlation_id="outbox-corr",
            summary="OpenSearch unreachable outbox test",
            source_type="syslog",
            source_name="rsyslog",
        )
        db_session.add(ev)
        db_session.flush()
        out_res = enqueue_or_index_events(db_session, [ev])
        db_session.commit()
        assert out_res["queued_outbox"] == 1
        assert (
            db_session.query(SearchIndexOutbox)
            .filter(SearchIndexOutbox.event_id == ev.id)
            .count()
            == 1
        )
    finally:
        os.environ.pop("OPENSEARCH_URL", None)
        get_settings.cache_clear()


def test_live_opensearch_and_postgres_rls_when_configured(db_session: Session) -> None:
    """Verify real PostgreSQL Row-Level Security & live OpenSearch in Profile B CI."""
    bind = db_session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        # Non-superuser role verification proves PostgreSQL RLS rejects cross-tenant reads
        db_session.execute(
            text(
                "DO $$ BEGIN IF NOT EXISTS "
                "(SELECT 1 FROM pg_roles WHERE rolname = 'bsx_tenant_reader') "
                "THEN CREATE ROLE bsx_tenant_reader "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT; END IF; END $$;"
            )
        )
        db_session.execute(text("GRANT USAGE ON SCHEMA public TO bsx_tenant_reader;"))
        db_session.execute(text("GRANT SELECT, INSERT ON security_events TO bsx_tenant_reader;"))
        db_session.execute(
            text(
                "INSERT INTO security_events "
                "(id, org_id, schema_version, event_type, category, severity, ip_address, "
                "correlation_id, summary, metadata_json, is_synthetic, occurred_at, "
                "source_type, source_name, event_outcome) "
                "VALUES ('rls-a-1', 'rls-org-a', '2.2-ocsf', 'RLS_EVT', 'SECURITY', 'HIGH', "
                "'127.0.0.1', 'c1', 'RLS A', '{}', true, NOW(), 'syslog', 'pg', 'UNKNOWN') "
                "ON CONFLICT (id) DO NOTHING;"
            )
        )
        db_session.execute(
            text(
                "INSERT INTO security_events "
                "(id, org_id, schema_version, event_type, category, severity, ip_address, "
                "correlation_id, summary, metadata_json, is_synthetic, occurred_at, "
                "source_type, source_name, event_outcome) "
                "VALUES ('rls-b-1', 'rls-org-b', '2.2-ocsf', 'RLS_EVT', 'SECURITY', 'HIGH', "
                "'127.0.0.1', 'c2', 'RLS B', '{}', true, NOW(), 'syslog', 'pg', 'UNKNOWN') "
                "ON CONFLICT (id) DO NOTHING;"
            )
        )
        db_session.execute(text("SET LOCAL ROLE bsx_tenant_reader;"))
        db_session.execute(text("SELECT set_config('app.current_org_id', 'rls-org-a', true);"))
        visible_ids = [
            r[0]
            for r in db_session.execute(
                text("SELECT id FROM security_events WHERE id IN ('rls-a-1', 'rls-b-1')")
            ).all()
        ]
        assert visible_ids == ["rls-a-1"]

    os_url = os.getenv("BSX_TEST_OPENSEARCH_URL", "").strip()
    if os_url:
        os.environ["OPENSEARCH_URL"] = os_url
        get_settings.cache_clear()
        try:
            st = get_opensearch_status(db_session)
            assert st["state"] == "LIVE"
            ev = SecurityEvent(
                org_id="org-ci-os",
                schema_version="2.2-ocsf",
                event_type="CI_OPENSEARCH_TEST",
                category="SECURITY",
                severity="HIGH",
                ip_address="198.51.100.77",
                correlation_id="ci-os-1",
                summary="Live OpenSearch CI event verification",
                source_type="suricata_eve",
                source_name="ci-suricata",
            )
            db_session.add(ev)
            db_session.flush()
            res = enqueue_or_index_events(db_session, [ev])
            db_session.commit()
            assert res["indexed"] == 1
            with httpx.Client(base_url=os_url, timeout=5.0) as cli:
                cli.post("/_refresh")
            fl = flush_opensearch_outbox(db_session, org_id="org-ci-os")
            assert fl["failed"] == 0
        finally:
            os.environ.pop("OPENSEARCH_URL", None)
            get_settings.cache_clear()
