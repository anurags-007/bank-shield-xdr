"""Phase 2 Live Endpoint Agent Registration, Heartbeat, Inventory & RBAC Tests."""

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.endpoint_telemetry import EndpointAgent
from app.models.telemetry import SecurityEvent
from tests.conftest import TEST_DEMO_PASSWORD


def test_agent_register_heartbeat_inventory_rbac_and_honest_staleness(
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

    # Auditor lacks endpoint:ingest
    r_deny = client.post(
        "/api/v1/agents/register",
        headers=aud_hdr,
        json={"agent_id": "unauth-agent", "hostname": "h", "os_family": "WINDOWS"},
    )
    assert r_deny.status_code == 403

    # Register endpoint agent cleanly
    r_reg = client.post(
        "/api/v1/agents/register",
        headers=admin_hdr,
        json={
            "agent_id": "bsx-go-lab-01",
            "hostname": "LAB-WIN-01",
            "os_family": "WINDOWS",
            "os_version": "Windows 11 10.0.22631",
            "arch": "amd64",
            "agent_version": "2.1.0-go",
            "ip_address": "127.0.0.1",
            "capabilities": [
                {"channel": "Application", "status": "AVAILABLE"},
                {"channel": "Security", "status": "ACCESS_DENIED"},
                {"channel": "Microsoft-Windows-Sysmon/Operational", "status": "NOT_INSTALLED"},
            ],
            "collect_modules": ["winlog", "sysinv_readonly"],
        },
    )
    assert r_reg.status_code == 200, r_reg.text
    assert r_reg.json()["status"] == "ONLINE"

    # Registration event must NOT be marked synthetic
    reg_evt = db_session.execute(
        select(SecurityEvent).where(SecurityEvent.event_type == "ENDPOINT_AGENT_REGISTERED")
    ).scalar_one()
    assert reg_evt.is_synthetic is False

    # Send heartbeat
    r_hb = client.post(
        "/api/v1/agents/heartbeat",
        headers=admin_hdr,
        json={
            "agent_id": "bsx-go-lab-01",
            "status": "ONLINE",
            "uptime_seconds": 12,
            "queue_depth": 1,
            "forwarded_total": 10,
            "dlq_total": 0,
            "goroutines": 8,
            "heap_alloc_bytes": 2097152,
        },
    )
    assert r_hb.status_code == 200

    # Send host inventory
    r_inv = client.post(
        "/api/v1/agents/inventory",
        headers=admin_hdr,
        json={
            "agent_id": "bsx-go-lab-01",
            "hostname": "LAB-WIN-01",
            "os_family": "WINDOWS",
            "os_version": "Windows 11",
            "ip_address": "127.0.0.1",
            "resources": {
                "cpu_count": 8,
                "sys_memory_total_mb": 16384.0,
                "sys_memory_used_pct": 52.0,
            },
            "security_posture": {
                "firewall_enabled": "ENABLED",
                "av_enabled": "ENABLED",
                "realtime_protection": "ENABLED",
                "auditd_active": "NOT_APPLICABLE",
            },
            "processes": [
                {
                    "pid": 4242,
                    "ppid": 100,
                    "name": "python.exe",
                    "command_line_redacted": "python.exe --secret [REDACTED]",
                }
            ],
            "services": [
                {
                    "name": "WinDefend",
                    "display_name": "Microsoft Defender",
                    "status": "Running",
                }
            ],
            "software": [
                {
                    "name": "openssl-runtime",
                    "version": "3.0.14",
                    "publisher": "OpenSSL",
                    "package_source": "windows_registry",
                }
            ],
            "sockets": [
                {
                    "protocol": "TCP",
                    "local_addr": "127.0.0.1",
                    "local_port": 8000,
                    "state": "LISTENING",
                    "pid": 4242,
                }
            ],
        },
    )
    assert r_inv.status_code == 200
    assert r_inv.json()["software_recorded"] == 1

    # Verify list & detail APIs
    r_list = client.get("/api/v1/agents", headers=aud_hdr)
    assert r_list.status_code == 200
    assert r_list.json()["summary"]["online"] >= 1

    r_det = client.get("/api/v1/agents/bsx-go-lab-01", headers=aud_hdr)
    assert r_det.status_code == 200
    body = r_det.json()
    assert body["software"][0]["package_name"] == "openssl-runtime"
    assert len(body["processes"]) == 1
    assert len(body["sockets"]) == 1

    # Verify honest staleness & offline detection when heartbeats stop
    ag = db_session.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == "bsx-go-lab-01")
    ).scalar_one()
    ag.last_heartbeat_at = utc_now() - timedelta(seconds=120)
    db_session.commit()
    r_stale = client.get("/api/v1/agents", headers=admin_hdr).json()
    assert r_stale["agents"][0]["status"] == "STALE"

    ag.last_heartbeat_at = utc_now() - timedelta(seconds=400)
    db_session.commit()
    r_off = client.get("/api/v1/agents", headers=admin_hdr).json()
    assert r_off["agents"][0]["status"] == "OFFLINE"
