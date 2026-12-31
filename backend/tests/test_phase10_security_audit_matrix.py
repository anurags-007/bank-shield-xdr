"""Phase 10 Security Audit Matrix: RBAC, BFLA, SSRF, separation of duties & headers on v2.1 APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import TEST_DEMO_PASSWORD


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_v21_endpoints_require_authentication_and_security_headers(client: TestClient) -> None:
    """Every new Phase 2/4/5/6 endpoint must enforce fail-closed 401 + security headers."""
    endpoints = [
        ("GET", "/api/v1/agents"),
        ("POST", "/api/v1/agents/register"),
        ("POST", "/api/v1/agents/heartbeat"),
        ("POST", "/api/v1/agents/inventory"),
        ("GET", "/api/v1/fim/overview"),
        ("POST", "/api/v1/fim/policies"),
        ("GET", "/api/v1/fim/baselines"),
        ("GET", "/api/v1/assets-vuln/overview"),
        ("POST", "/api/v1/assets-vuln/scan"),
        ("POST", "/api/v1/assets-vuln/advisories/ingest"),
        ("POST", "/api/v1/assets-vuln/advisories/sync-kev"),
        ("GET", "/api/v1/detection-rules/analytics/summary"),
    ]
    for method, path in endpoints:
        resp = client.request(method, path)
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}"
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in (resp.headers.get("content-security-policy") or "")


def test_v21_bfla_and_separation_of_duties_enforced(client: TestClient) -> None:
    """Auditor read-only role blocked from mutations; super_admin blocked from SoD approval."""
    auditor_hdr = _login(client, "auditor@bankshield.local")
    admin_hdr = _login(client, "soc.admin@bankshield.local")

    # Read-only auditor must get 403 on all Phase 2/4/5 mutating endpoints
    assert (
        client.post(
            "/api/v1/agents/register",
            headers=auditor_hdr,
            json={"agent_id": "agent-1", "hostname": "h1", "os_family": "windows"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/fim/policies",
            headers=auditor_hdr,
            json={"policy_name": "p-aud", "os_target": "ALL", "watch_paths": ["/etc/bsx"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/assets-vuln/scan",
            headers=auditor_hdr,
            json={},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/assets-vuln/advisories/sync-kev",
            headers=auditor_hdr,
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/assets-vuln/findings/nonexistent/lifecycle",
            headers=auditor_hdr,
            json={"lifecycle_status": "PATCHED", "remediation_note": "bypass attempt"},
        ).status_code
        == 403
    )

    # Strict Pydantic schema rejection (422) rather than 500 stack trace leak on invalid payloads
    bad_vuln = client.post(
        "/api/v1/assets-vuln/advisories/ingest",
        headers=admin_hdr,
        json={
            "advisories": [
                {
                    "cve_id": "BAD",
                    "ecosystem": "invalid_eco",
                    "package_name": "openssl",
                    "unexpected_extra_field": "mass_assignment",
                }
            ]
        },
    )
    assert bad_vuln.status_code == 422
    assert "Traceback" not in bad_vuln.text

    # super_admin lacks config:approve SoD permission on FIM baseline approval
    assert (
        client.post(
            "/api/v1/fim/events/missing-evt/approve-baseline",
            headers=admin_hdr,
        ).status_code
        == 403
    )
