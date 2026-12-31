"""Security closure regression tests covering ReDoS, SSRF, CWE-209, headers & MFA audit."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.job_worker import claim_and_run_pending_jobs, enqueue_background_job
from app.core.kms import KmsAccessDeniedError
from app.core.mfa_crypto import decrypt_mfa_secret
from app.core.seed import seed_rbac_and_users
from app.correlation.investigations_engine import _parse_restricted_hunt_query
from app.enterprise.observability_dr_devsecops import (
    create_encrypted_backup,
    verify_backup_integrity,
)
from app.enterprise.zero_trust_crypto_privacy import verify_oidc_id_token
from app.graph.neo4j_adapter import Neo4jCommunityAdapter
from app.models.governance import AuditLog
from app.models.iam import User
from app.models.siem import IntegrationConfiguration
from app.security_analytics.api_security import build_validated_external_url
from app.security_analytics.threat_intel_feeds import fetch_optional_feed_with_ssrf_guard
from app.siem.adapters import WazuhAdapter
from app.siem.rule_engine import RuleParseError, evaluate_condition, safe_compile_regex


def test_re2_and_hunt_redos_hardening() -> None:
    # Polynomial python backtracking patterns must evaluate cleanly in linear time or fail safely
    with pytest.raises(RuleParseError):
        safe_compile_regex(".*.*.*x")
    with pytest.raises(RuleParseError):
        safe_compile_regex(r"(a)\1")
    with pytest.raises(RuleParseError):
        safe_compile_regex("(?=a)b")

    # Even multi-term safe RE2 pattern on 1024-char string completes well under 50 ms
    pat = safe_compile_regex(r"^(?:brute|spray).*attempt$")
    t0 = time.perf_counter()
    assert pat.search("a" * 1024) is None
    assert (time.perf_counter() - t0) * 1000.0 < 50.0
    assert evaluate_condition(
        {"summary": "Detected BRUTE login attempt"},
        {"field": "summary", "op": "regex", "value": r"(?:brute|spray).*attempt"},
    )

    # Polynomial space-padded hunt query completes linearly
    t1 = time.perf_counter()
    mode, clauses = _parse_restricted_hunt_query((" " * 400) + "severity=CRITICAL OR risk>=80")
    assert (time.perf_counter() - t1) * 1000.0 < 50.0
    assert mode == "OR" and len(clauses) == 2


def test_ssrf_allowlist_https_and_operations_status_hardening(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. URL reconstruction rejects http for OIDC, non-allowlisted hosts, and non-443 ports
    ok_http, _, _ = build_validated_external_url(
        "http://sso.example.org/jwks.json",
        allowed_hosts={"sso.example.org"},
        require_https=True,
        resolve_dns=False,
    )
    assert ok_http is False

    ok_port, _, _ = build_validated_external_url(
        "https://feodotracker.abuse.ch:8443/downloads/ipblocklist.csv",
        allowed_hosts={"feodotracker.abuse.ch"},
        require_https=True,
        allowed_ports={443},
        resolve_dns=False,
    )
    assert ok_port is False

    ok_allow, _, rebuilt = build_validated_external_url(
        "https://FEODOTRACKER.ABUSE.CH/downloads/ipblocklist.csv?v=1#frag",
        allowed_hosts={"feodotracker.abuse.ch"},
        require_https=True,
        resolve_dns=False,
    )
    assert ok_allow is True
    assert rebuilt == "https://feodotracker.abuse.ch/downloads/ipblocklist.csv?v=1"

    # 2. OIDC JWKS blocks non-allowlisted hosts
    import base64

    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT","kid":"k1"}').rstrip(b"=").decode()
    pay = (
        base64.urlsafe_b64encode(b'{"sub":"u1","iss":"https://idp.sim","aud":"app"}')
        .rstrip(b"=")
        .decode()
    )
    with pytest.raises(ValueError, match="Blocked untrusted OIDC jwks_uri"):
        verify_oidc_id_token(
            f"{hdr}.{pay}.sig",
            expected_issuer="https://idp.sim",
            expected_audience="app",
            jwks_uri="https://evil.example/jwks.json",
            pkce_verifier=None,
        )

    # 3. External TI feed probe rejects arbitrary public & private destinations
    ti_res = fetch_optional_feed_with_ssrf_guard("https://evil.example/payload")
    assert ti_res["status"] == "BLOCKED_SSRF_GUARD"

    # 4. /operations-status rejects non-loopback collector health URLs cleanly
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(
        settings, "go_collector_health_url", "http://169.254.169.254:8090/healthz"
    )
    # Login via test fixture password
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": "soc.admin@bankshield.local", "password": "TestSynthetic!Password#2026"},
    ).json()["access_token"]
    ops = client.get(
        "/api/v1/system/operations-status", headers={"Authorization": f"Bearer {tok}"}
    )
    assert ops.status_code == 200
    assert ops.json()["go_collector"]["status"] == "INVALID_URL"


def test_cwe209_stack_trace_sanitization_and_corp_headers(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. CORP & COOP headers present (clears ZAP rule 90004)
    health = client.get("/api/v1/system/health")
    assert health.status_code == 200
    assert health.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert health.headers.get("Cross-Origin-Opener-Policy") == "same-origin"

    # 2. Neo4j / SIEM adapter / backup verify never return raw internal path exception strings
    with patch("neo4j.GraphDatabase.driver", side_effect=RuntimeError("SECRET_DSN_C:\\internal")):
        neo_res = Neo4jCommunityAdapter(uri="bolt://127.0.0.1:7687", password="pw").check_health()
        assert neo_res["status"] == "UNAVAILABLE"
        assert "SECRET_DSN" not in neo_res["error"]

    cfg = IntegrationConfiguration(
        integration_type="WAZUH",
        name="wazuh-err-test",
        endpoint_url="https://127.0.0.1:55000",
        auth_mode="ENV_BEARER",
        verify_tls=True,
        is_enabled=True,
    )
    with patch("httpx.Client.get", side_effect=OSError("C:\\secret\\internal\\socket")):
        w_res = WazuhAdapter.check_health(cfg)
        assert w_res["status"] == "UNREACHABLE"
        assert "C:\\secret" not in w_res["error"]

    from cryptography.exceptions import InvalidTag

    from app.enterprise import observability_dr_devsecops as obs_mod

    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", tmp_path / "bkp")
    adm = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    b_job, _art = create_encrypted_backup(db_session, actor_user_id=adm.id, actor_email=adm.email)
    db_session.flush()
    with patch(
        "app.enterprise.observability_dr_devsecops.AESGCM.decrypt",
        side_effect=InvalidTag("C:\\internal\\vault\\key_leak"),
    ):
        b_ver = verify_backup_integrity(db_session, backup_job_id=b_job.id)
    assert b_ver["passed"] is False
    assert b_ver["reason"].startswith("Decrypt failed (")
    assert "C:\\internal" not in b_ver["reason"]

    # 3. Unhandled background worker exceptions do not expose raw exception trace strings
    job = enqueue_background_job(
        db_session, job_type="SIEM_DETECTION", idempotency_key="sec-cwe209-worker", max_retries=0
    )
    db_session.flush()
    with patch(
        "app.core.job_worker._execute_job_payload",
        side_effect=RuntimeError("INTERNAL_SQL_PATH=/var/db/secret"),
    ):
        claim_and_run_pending_jobs(db_session, worker_id="w-cwe209", max_jobs=5)
    db_session.refresh(job)
    assert job.status == "DEAD_LETTER"
    assert "INTERNAL_SQL_PATH" not in (job.dead_letter_reason or "")
    assert "RuntimeError" in (job.dead_letter_reason or "")


def test_mfa_malformed_key_id_audit_isolation_and_seed_stdout_safety(
    db_session: Session, tmp_path: Path
) -> None:
    adm = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    with pytest.raises(KmsAccessDeniedError):
        decrypt_mfa_secret(
            db_session,
            user_id=adm.id,
            stored_value="mfa:v1:LEAKED_SUBSTRING_IN_SECRET:nonce:ct",
            actor_user_id=adm.id,
            actor_email=adm.email,
        )
    audits = db_session.execute(
        select(AuditLog).where(AuditLog.action == "KEY_ACCESS_DENIED")
    ).scalars().all()
    assert audits
    assert all("LEAKED_SUBSTRING_IN_SECRET" not in a.resource_id for a in audits)

    # Seed return value must never include cleartext generated password
    res = seed_rbac_and_users(db_session)
    assert "generated_password" not in res
    assert "ephemeral_credential_initialized" in res


def test_ssrf_cgnat_transition_ipv6_proxy_and_openbao_hardening(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import get_settings
    from app.core.kms import KmsConfigurationError, OpenBaoTransitProvider

    # 1. CGNAT (RFC 6598) & IPv6 transition/mapped/control-char bypasses blocked
    for bad_url in (
        "https://100.64.0.1/feed",
        "https://[2002:0a00:0001::1]/feed",
        "https://[64:ff9b::127.0.0.1]/feed",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://feodotracker.abuse.ch\\@evil.example/x",
        "https://user:pass@feodotracker.abuse.ch/x",
        "https://feodotracker.abuse.ch/\nx",
    ):
        ok, _, rebuilt = build_validated_external_url(bad_url, resolve_dns=False)
        assert ok is False and rebuilt is None, f"Expected block for {bad_url}"

    # 2. Non-loopback external SIEM endpoint must use HTTPS
    http_cfg = IntegrationConfiguration(
        integration_type="WAZUH",
        name="wazuh-cleartext-test",
        endpoint_url="http://wazuh.sim.invalid:443",
        auth_mode="ENV_BEARER",
        verify_tls=True,
        is_enabled=True,
    )
    assert WazuhAdapter.check_health(http_cfg)["status"] == "BLOCKED_SSRF_GUARD"

    # 3. OpenBao blocks metadata target & isolates proxy environment vars
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OPENBAO_ADDR", "https://metadata.google.internal:8200")
    monkeypatch.setenv("OPENBAO_TOKEN", "scoped-non-root-token")
    with pytest.raises(KmsConfigurationError):
        OpenBaoTransitProvider()

    monkeypatch.setenv("OPENBAO_ADDR", "https://vault.bankshield.internal:8200")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    prov = OpenBaoTransitProvider()
    with prov._client() as cli:
        # trust_env=False guarantees no env proxy mounts are installed
        assert not cli._mounts

    # 4. /operations-status rejects arbitrary path in go_collector_health_url
    settings = get_settings()
    monkeypatch.setattr(settings, "go_collector_health_url", "http://127.0.0.1:8090/admin")
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": "soc.admin@bankshield.local", "password": "TestSynthetic!Password#2026"},
    ).json()["access_token"]
    ops = client.get(
        "/api/v1/system/operations-status", headers={"Authorization": f"Bearer {tok}"}
    )
    assert ops.status_code == 200
    assert ops.json()["go_collector"]["status"] == "INVALID_URL"


def test_re2_rust_parity_missing_native_fallback_and_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bankshield_rust_engine as bsx

    # Differential parity: 2 unbounded quantifiers rejected identically in Rust & Python RE2
    with pytest.raises(RuleParseError):
        safe_compile_regex(".*.*x")
    with pytest.raises(ValueError):
        bsx.regex_validate_safe(".*.*x")

    # Even with native Rust engine explicitly disabled, RE2 runs safely with no Python backtracking
    monkeypatch.setenv("USE_RUST_DETECTION_ENGINE", "false")
    with pytest.raises(RuleParseError):
        evaluate_condition(
            {"summary": "aaaa"},
            {"field": "summary", "op": "regex", "value": "(a+)+"},
        )
    assert (
        evaluate_condition(
            {"summary": "Detected BRUTE spray"},
            {"field": "summary", "op": "regex", "value": r"(?:brute|spray).*"},
        )
        is True
    )


def test_secret_logging_redaction_and_live_mode_isolation(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.audit import verify_audit_chain
    from app.core.config import Settings, get_settings
    from app.core.logging import sanitize_exception_message, sanitize_log_text
    from app.core.mfa_crypto import encrypt_mfa_secret

    raw = "postgresql+psycopg://bankshield:SuperSecretPw99@db:5432/app Bearer eyJsecret.jwt.sig"
    scrubbed = sanitize_log_text(raw)
    assert "SuperSecretPw99" not in scrubbed
    assert "eyJsecret" not in scrubbed
    exc_summary = sanitize_exception_message(RuntimeError("token=secret123 path=/var/x"))
    assert "secret123" not in exc_summary and exc_summary == "RuntimeError"

    # HTTP 422 must omit raw user password input from error details
    bad_login = client.post("/api/v1/auth/login", json={"email": "not-an-email", "password": "P"})
    assert bad_login.status_code == 422
    assert '"input": "P"' not in bad_login.text

    # LIVE operating mode automatically forces simulation_mode=False & blocks /simulation/generate
    live_cfg = Settings(operating_mode="LIVE", simulation_mode=True)
    assert live_cfg.simulation_mode is False

    settings = get_settings()
    orig_op = settings.operating_mode
    orig_sim = settings.simulation_mode
    monkeypatch.setattr(settings, "operating_mode", "LIVE")
    monkeypatch.setattr(settings, "simulation_mode", False)
    try:
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": "soc.admin@bankshield.local", "password": "TestSynthetic!Password#2026"},
        ).json()["access_token"]
        r_sim = client.post(
            "/api/v1/simulation/generate",
            json={"profile": "micro", "seed": 1},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_sim.status_code == 403
    finally:
        monkeypatch.setattr(settings, "operating_mode", orig_op)
        monkeypatch.setattr(settings, "simulation_mode", orig_sim)

    # CodeQL Alert #5 factual verification: password is Argon2id, MFA encrypted AES-GCM, audit valid
    adm = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    assert adm.password_hash.startswith("$argon2id$")
    adm.mfa_secret = encrypt_mfa_secret(
        db_session,
        user_id=adm.id,
        plaintext_secret="JBSWY3DPEHPK3PXP",
        actor_user_id=adm.id,
        actor_email=adm.email,
    )
    assert adm.mfa_secret.startswith("mfa:v1:")
    assert verify_audit_chain(db_session)["valid"] is True
