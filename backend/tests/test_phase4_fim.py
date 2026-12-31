"""Phase 4 File Integrity Monitoring (FIM) Engine, Approval & Debounce Tests."""

import hashlib
from pathlib import Path

from sqlalchemy.orm import Session

from tests.conftest import TEST_DEMO_PASSWORD


def test_fim_baseline_create_modify_delete_permission_debounce_and_approval(
    client, db_session: Session, tmp_path: Path
) -> None:
    watch_dir = tmp_path / "fim_watch"
    watch_dir.mkdir()
    target_file = watch_dir / "sshd_config.conf"
    ignored_tmp = watch_dir / "scratch.tmp"
    target_file.write_bytes(b"PermitRootLogin no\n")
    ignored_tmp.write_bytes(b"temp_data")

    orig_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()

    pw = TEST_DEMO_PASSWORD
    admin_tok = client.post(
        "/api/v1/auth/login", json={"email": "soc.admin@bankshield.local", "password": pw}
    ).json()["access_token"]
    aud_tok = client.post(
        "/api/v1/auth/login", json={"email": "auditor@bankshield.local", "password": pw}
    ).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    aud_hdr = {"Authorization": f"Bearer {aud_tok}"}

    # Create FIM policy
    r_pol = client.post(
        "/api/v1/fim/policies",
        headers=admin_hdr,
        json={
            "policy_name": "Core Security Configs",
            "os_target": "ALL",
            "watch_paths": [str(watch_dir)],
            "exclusions": ["*.tmp"],
            "debounce_seconds": 120,
            "require_baseline_approval": True,
        },
    )
    assert r_pol.status_code == 201
    pol_id = r_pol.json()["id"]

    # First scan initializes baseline cleanly and skips *.tmp exclusions
    r_scan1 = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_scan1.status_code == 200
    assert r_scan1.json()["baseline_initialized"] is True
    assert r_scan1.json()["files_scanned"] == 1

    # Verify FIM never alters monitored file content
    assert hashlib.sha256(target_file.read_bytes()).hexdigest() == orig_sha

    # Repeated clean scan finds zero diffs
    r_scan2 = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_scan2.json()["changes_detected"] == 0

    # Modify critical config + create new script
    target_file.write_bytes(b"PermitRootLogin yes\n")
    dropped = watch_dir / "dropper.ps1"
    dropped.write_bytes(b"Write-Host 'test'\n")

    r_scan3 = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_scan3.json()["changes_detected"] == 2

    # Immediate repeat scan debounces both open changes cleanly instead of creating duplicates
    r_scan4 = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_scan4.json()["changes_detected"] == 0
    assert r_scan4.json()["debounced_count"] == 2

    ov = client.get("/api/v1/fim/overview", headers=aud_hdr).json()
    mod_ev = next(e for e in ov["events"] if e["change_type"] == "MODIFIED")
    assert mod_ev["severity"] == "CRITICAL"
    assert mod_ev["occurrence_count"] == 2

    # Auditor and super_admin lack config:approve (separation of duties -> soc_manager)
    r_deny = client.post(f"/api/v1/fim/events/{mod_ev['id']}/approve-baseline", headers=aud_hdr)
    assert r_deny.status_code == 403
    r_deny_adm = client.post(
        f"/api/v1/fim/events/{mod_ev['id']}/approve-baseline", headers=admin_hdr
    )
    assert r_deny_adm.status_code == 403

    # SOC Manager independently approves modified hash into baseline cleanly
    mgr_tok = client.post(
        "/api/v1/auth/login", json={"email": "soc.manager@bankshield.local", "password": pw}
    ).json()["access_token"]
    mgr_hdr = {"Authorization": f"Bearer {mgr_tok}"}
    r_app = client.post(f"/api/v1/fim/events/{mod_ev['id']}/approve-baseline", headers=mgr_hdr)
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "BASELINE_APPROVED"

    created_ev = next(e for e in ov["events"] if e["change_type"] == "CREATED")
    r_app2 = client.post(f"/api/v1/fim/events/{created_ev['id']}/approve-baseline", headers=mgr_hdr)
    assert r_app2.status_code == 200

    # Clean post-approval scan reports zero drift
    r_clean = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_clean.json()["changes_detected"] == 0

    # Delete approved file -> detects DELETED
    dropped.unlink()
    r_scan5 = client.post(
        f"/api/v1/fim/policies/{pol_id}/scan",
        headers=admin_hdr,
        json={"hostname": "LAB-FIM-01"},
    )
    assert r_scan5.status_code == 200
    assert r_scan5.json()["changes_detected"] >= 1

    # Change permissions (chmod read-only -> detects PERMISSION_CHANGE)
    import os
    import stat

    os.chmod(target_file, stat.S_IREAD)
    try:
        r_scan6 = client.post(
            f"/api/v1/fim/policies/{pol_id}/scan",
            headers=admin_hdr,
            json={"hostname": "LAB-FIM-01"},
        )
        assert r_scan6.status_code == 200
        ev_types = {
            e["change_type"]
            for e in client.get("/api/v1/fim/overview", headers=aud_hdr).json()["events"]
        }
        assert "DELETED" in ev_types
        assert "PERMISSION_CHANGE" in ev_types
    finally:
        os.chmod(target_file, stat.S_IREAD | stat.S_IWRITE)
