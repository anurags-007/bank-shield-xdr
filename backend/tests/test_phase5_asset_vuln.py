"""Phase 5 Asset Inventory, Strict Vulnerability Matching, Lifecycle & SBOM Tests."""

from sqlalchemy.orm import Session

from app.vuln.matcher import is_package_vulnerable
from tests.conftest import TEST_DEMO_PASSWORD


def test_strict_version_matching_rejects_lookalikes_and_patched_versions() -> None:
    # Lookalike name MUST NOT match
    assert (
        is_package_vulnerable(
            installed_name="openssh-client",
            installed_version="9.6p1",
            installed_ecosystem="LINUX",
            advisory_package="openssh-server",
            advisory_ecosystem="LINUX",
            fixed_version="9.8p1",
        )
        is False
    )
    assert (
        is_package_vulnerable(
            installed_name="python-dotenv",
            installed_version="0.19.0",
            installed_ecosystem="PYPI",
            advisory_package="python",
            advisory_ecosystem="LINUX",
            fixed_version="3.12.0",
        )
        is False
    )
    # Ecosystem mismatch MUST NOT match
    assert (
        is_package_vulnerable(
            installed_name="openssl",
            installed_version="1.1.1",
            installed_ecosystem="WINDOWS",
            advisory_package="openssl",
            advisory_ecosystem="LINUX",
            fixed_version="3.0.14",
        )
        is False
    )
    # Unknown version MUST NOT trigger false positive
    assert (
        is_package_vulnerable(
            installed_name="openssl",
            installed_version="unknown",
            installed_ecosystem="LINUX",
            advisory_package="openssl",
            advisory_ecosystem="LINUX",
            fixed_version="3.0.14",
        )
        is False
    )
    # Patched version >= fixed_version -> False
    assert (
        is_package_vulnerable(
            installed_name="openssl",
            installed_version="3.0.15",
            installed_ecosystem="LINUX",
            advisory_package="openssl",
            advisory_ecosystem="LINUX",
            fixed_version="3.0.14",
        )
        is False
    )
    # Truly affected version inside [gte, lt) -> True
    assert (
        is_package_vulnerable(
            installed_name="openssh-server",
            installed_version="9.6p1",
            installed_ecosystem="LINUX",
            advisory_package="openssh-server",
            advisory_ecosystem="LINUX",
            affected_gte="8.5p1",
            fixed_version="9.8p1",
        )
        is True
    )


def test_asset_vuln_e2e_criticality_sbom_and_lifecycle(
    client, db_session: Session
) -> None:
    pw = TEST_DEMO_PASSWORD
    admin_tok = client.post(
        "/api/v1/auth/login", json={"email": "soc.admin@bankshield.local", "password": pw}
    ).json()["access_token"]
    aud_tok = client.post(
        "/api/v1/auth/login", json={"email": "auditor@bankshield.local", "password": pw}
    ).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    aud_hdr = {"Authorization": f"Bearer {aud_tok}"}

    # Register host + software inventory (exact match + lookalike + patched package)
    client.post(
        "/api/v1/agents/register",
        headers=admin_hdr,
        json={"agent_id": "vuln-agent-1", "hostname": "LNX-CORE-01", "os_family": "LINUX"},
    )
    client.post(
        "/api/v1/agents/inventory",
        headers=admin_hdr,
        json={
            "agent_id": "vuln-agent-1",
            "hostname": "LNX-CORE-01",
            "os_family": "LINUX",
            "software": [
                {"name": "openssh-server", "version": "9.6p1", "package_source": "dpkg"},
                {"name": "openssh-client", "version": "9.6p1", "package_source": "dpkg"},
                {"name": "openssl", "version": "3.0.15", "package_source": "dpkg"},
            ],
        },
    )

    # Ingest advisories
    r_adv = client.post(
        "/api/v1/assets-vuln/advisories/ingest",
        headers=admin_hdr,
        json={
            "advisories": [
                {
                    "cve_id": "CVE-2024-6387",
                    "cwe_id": "CWE-362",
                    "ecosystem": "LINUX",
                    "package_name": "openssh-server",
                    "affected_version_gte": "8.5p1",
                    "fixed_version": "9.8p1",
                    "cvss_score": 8.1,
                    "epss_score": 0.74,
                    "is_kev": True,
                    "summary": "OpenSSH regreSSHion signal handler race condition.",
                    "remediation": "Upgrade openssh-server to 9.8p1 or later.",
                },
                {
                    "cve_id": "CVE-2024-OPENSSL-FIXED",
                    "cwe_id": "CWE-119",
                    "ecosystem": "LINUX",
                    "package_name": "openssl",
                    "fixed_version": "3.0.14",
                    "cvss_score": 7.5,
                    "epss_score": 0.30,
                    "is_kev": False,
                },
            ]
        },
    )
    assert r_adv.status_code == 201

    # Strict assessment matches ONLY openssh-server (1 finding, ignoring client & patched openssl)
    r_scan = client.post("/api/v1/assets-vuln/scan", headers=admin_hdr, json={})
    assert r_scan.status_code == 200
    assert r_scan.json()["findings_created_or_updated"] == 1

    # Elevate criticality to CRITICAL -> recalculates priority score higher
    r_crit = client.put(
        "/api/v1/assets-vuln/assets/LNX-CORE-01/criticality",
        headers=admin_hdr,
        json={"asset_criticality": "CRITICAL", "exposure_tier": "INTERNET_FACING"},
    )
    assert r_crit.status_code == 200

    ov = client.get("/api/v1/assets-vuln/overview", headers=aud_hdr).json()
    assert ov["summary"]["findings_total"] == 1
    finding = ov["findings"][0]
    assert finding["cve_id"] == "CVE-2024-6387"
    assert finding["asset_criticality"] == "CRITICAL"
    assert finding["priority_score"] > 80.0

    # Generate CycloneDX 1.5 per-asset SBOM
    r_sbom = client.get("/api/v1/assets-vuln/assets/LNX-CORE-01/sbom", headers=aud_hdr)
    assert r_sbom.status_code == 200
    assert r_sbom.json()["component_count"] == 3
    assert len(r_sbom.json()["sbom_sha256"]) == 64

    # Update lifecycle status cleanly (Auditor rejected 403; Admin allowed)
    r_deny = client.patch(
        f"/api/v1/assets-vuln/findings/{finding['id']}/lifecycle",
        headers=aud_hdr,
        json={"lifecycle_status": "PATCHED", "remediation_note": "Upgraded"},
    )
    assert r_deny.status_code == 403

    r_patch = client.patch(
        f"/api/v1/assets-vuln/findings/{finding['id']}/lifecycle",
        headers=admin_hdr,
        json={
            "lifecycle_status": "IN_REMEDIATION",
            "remediation_note": "Change ticket #CHG-401 scheduled",
        },
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["lifecycle_status"] == "IN_REMEDIATION"
