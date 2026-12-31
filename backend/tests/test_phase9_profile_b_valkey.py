"""Phase 8-9 tests: event source serialization, honest adapters, Valkey distributed limiting."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.middleware import CorrelationAndSecurityMiddleware
from app.core.security import utc_now
from app.models.telemetry import SecurityEvent
from tests.conftest import TEST_DEMO_PASSWORD


def test_security_events_list_preserves_source_type_and_endpoint_adapter_truth(
    client: TestClient,
    db_session: Any,
) -> None:
    """Verify SecurityEventOut exposes source_type/hostname and endpoint overview tracks agents."""
    tok = client.post(
        "/api/v1/auth/login",
        json={"email": "soc.admin@bankshield.local", "password": TEST_DEMO_PASSWORD},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {tok}"}
    ev = SecurityEvent(
        event_type="WIN_EVENT_4688",
        source_type="windows_event_log",
        source_name="winlog-collector",
        hostname="win-lab-host",
        category="ENDPOINT",
        severity="LOW",
        ip_address="127.0.0.1",
        correlation_id="corr-win-1",
        summary="Live collector telemetry sample",
        metadata_json='{"channel":"System"}',
        is_synthetic=False,
        occurred_at=utc_now(),
    )
    db_session.add(ev)
    db_session.commit()

    r = client.get("/api/v1/security-events?search=win-lab-host", headers=admin_headers)
    if not r.json()["items"]:
        r = client.get("/api/v1/security-events?page_size=25", headers=admin_headers)
    assert r.status_code == 200
    items = r.json()["items"]
    matched = [i for i in items if i["event_type"] == "WIN_EVENT_4688"]
    assert len(matched) >= 1
    assert matched[0]["source_type"] == "windows_event_log"
    assert matched[0]["source_name"] == "winlog-collector"
    assert matched[0]["hostname"] == "win-lab-host"
    assert matched[0]["is_synthetic"] is False

    ep = client.get("/api/v1/security-analytics/endpoint/overview", headers=admin_headers)
    assert ep.status_code == 200
    adapter = ep.json()["adapter_status"]
    assert "LOCAL_FIXTURE_CACHE" not in adapter["cve_kev_epss"]


class _SharedFakeValkey:
    """In-memory atomic counter stand-in simulating a shared Valkey store across workers."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    def pipeline(self) -> _FakePipe:
        return _FakePipe(self)


class _FakePipe:
    def __init__(self, store: _SharedFakeValkey) -> None:
        self.store = store
        self.ops: list[tuple[str, str]] = []

    def incr(self, key: str) -> None:
        self.ops.append(("incr", key))

    def expire(self, key: str, _ttl: int) -> None:
        self.ops.append(("expire", key))

    def execute(self) -> list[int]:
        out: list[int] = []
        for op, key in self.ops:
            if op == "incr":
                self.store.counts[key] = self.store.counts.get(key, 0) + 1
                out.append(self.store.counts[key])
            else:
                out.append(1)
        return out


class _DownValkey:
    def pipeline(self) -> _DownValkey:
        raise ConnectionError("Simulated Valkey outage")


def test_valkey_distributed_rate_limit_across_workers_and_outage_fallback(
    monkeypatch: Any,
) -> None:
    """Two middleware instances share Valkey quotas and fail gracefully to local on outage."""

    async def dummy_app(_scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    settings = get_settings()
    monkeypatch.setattr(settings, "valkey_url", "redis://valkey-sim:6379/0")
    monkeypatch.setattr(settings, "rate_limit_requests_per_minute", 3)

    shared_store = _SharedFakeValkey()
    mw1 = CorrelationAndSecurityMiddleware(dummy_app)
    mw2 = CorrelationAndSecurityMiddleware(dummy_app)
    mw1._valkey_clients["redis://valkey-sim:6379/0"] = shared_store
    mw2._valkey_clients["redis://valkey-sim:6379/0"] = shared_store

    async def _send_req(mw: CorrelationAndSecurityMiddleware, ip: str = "10.0.0.9") -> int:
        statuses: list[int] = []

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            if msg["type"] == "http.response.start":
                statuses.append(int(msg["status"]))

        await mw(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/system/health",
                "headers": [],
                "client": (ip, 50000),
            },
            _recv,
            _send,
        )
        return statuses[0]

    # Worker 1 takes 2 requests, Worker 2 takes 1 -> 4th across Worker 2 is 429!
    assert asyncio.run(_send_req(mw1)) == 200
    assert asyncio.run(_send_req(mw1)) == 200
    assert asyncio.run(_send_req(mw2)) == 200
    assert asyncio.run(_send_req(mw2)) == 429

    # Outage recovery: failing Valkey seamlessly falls back to in-memory bucket
    mw1._valkey_clients["redis://valkey-sim:6379/0"] = _DownValkey()
    assert asyncio.run(_send_req(mw1, ip="10.0.0.99")) == 200
