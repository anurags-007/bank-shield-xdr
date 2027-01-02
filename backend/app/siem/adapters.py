"""Optional Wazuh and OpenSearch SIEM integration adapters with honest health checks."""

import json
import os
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.security import utc_now
from app.models.siem import IntegrationConfiguration, IntegrationHealth, SecurityAlert
from app.models.telemetry import SecurityEvent
from app.security_analytics.api_security import build_validated_external_url
from app.security_analytics.threat_intel_feeds import _PinnedPublicSyncBackend
from app.siem.normalizer import normalize_event

logger = get_logger("bankshield.siem.adapters")
_MAX_SIEM_HEALTH_BYTES = 262_144


def _validate_siem_endpoint(url: str) -> tuple[bool, str, bool, str | None]:
    """Validate SIEM adapter endpoint against SSRF; require HTTPS for external targets."""
    raw = url.strip()
    if "\\" in raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        return False, "Invalid control character or backslash in SIEM endpoint.", False, None
    parsed = urlparse(raw)
    settings = get_settings()
    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid port in SIEM endpoint.", False, None
    is_lab_loopback = (
        settings.app_env.lower() != "production"
        and (parsed.hostname or "") == "127.0.0.1"
        and parsed.scheme.lower() in {"http", "https"}
        and (port is not None and port >= 1024)
        and not parsed.username
        and not parsed.password
        and "@" not in parsed.netloc
    )
    if is_lab_loopback:
        rebuilt = f"{parsed.scheme.lower()}://127.0.0.1:{port}{parsed.path or ''}"
        return True, "OK_LAB_LOOPBACK", True, rebuilt.rstrip("/")
    ok, reason, rebuilt = build_validated_external_url(
        raw, require_https=True, allowed_ports={443, 8443, 9200, 55000}
    )
    return ok, reason, False, (rebuilt.rstrip("/") if rebuilt else None)


def ensure_default_integrations(db: Session) -> None:
    defaults = [
        (
            "WAZUH",
            "wazuh-manager",
            os.getenv("WAZUH_API_URL", ""),
            "ENV_BEARER",
            True,
            {
                "env_user_var": "WAZUH_API_USER",
                "env_secret_var": "WAZUH_API_PASSWORD",  # nosec B105
            },
        ),
        (
            "OPENSEARCH",
            "opensearch-siem",
            os.getenv("OPENSEARCH_URL", ""),
            "ENV_BASIC",
            True,
            {
                "index_prefix": "bankshield-events",
                "env_user_var": "OPENSEARCH_USER",
                "env_secret_var": "OPENSEARCH_PASSWORD",  # nosec B105
            },
        ),
    ]
    for itype, name, url, auth_mode, verify_tls, cfg in defaults:
        row = db.execute(
            select(IntegrationConfiguration).where(IntegrationConfiguration.name == name)
        ).scalar_one_or_none()
        if row is None:
            row = IntegrationConfiguration(
                integration_type=itype,
                name=name,
                endpoint_url=url,
                auth_mode=auth_mode,
                verify_tls=verify_tls,
                is_enabled=bool(url),
                config_json=json.dumps(cfg),
            )
            db.add(row)
            db.flush()
            db.add(
                IntegrationHealth(
                    integration_id=row.id,
                    status="NOT_CONFIGURED" if not url else "UNKNOWN",
                    latency_ms=0.0,
                    last_error="No live endpoint configured (lightweight mode active)."
                    if not url
                    else None,
                )
            )
    db.flush()


class WazuhAdapter:
    """Adapter for normalizing Wazuh alerts and probing Wazuh Manager API."""

    @staticmethod
    def map_wazuh_alert(raw_alert: dict[str, Any]) -> dict[str, Any]:
        payload = {**raw_alert, "source_type": "wazuh_json", "source_name": "wazuh-manager"}
        return normalize_event(payload, default_source_name="wazuh-manager")

    @staticmethod
    def check_health(cfg: IntegrationConfiguration) -> dict[str, Any]:
        if not cfg.endpoint_url or not cfg.is_enabled:
            return {
                "status": "NOT_CONFIGURED",
                "latency_ms": 0.0,
                "error": "Wazuh endpoint URL not configured or disabled (lightweight mode).",
            }
        if not cfg.verify_tls:
            return {
                "status": "BLOCKED_INSECURE_TLS",
                "latency_ms": 0.0,
                "error": "Disabling TLS verification on external SIEM endpoints is prohibited.",
            }
        ok, reason, is_lab_loopback, safe_base = _validate_siem_endpoint(cfg.endpoint_url)
        if not ok or safe_base is None:
            return {"status": "BLOCKED_SSRF_GUARD", "latency_ms": 0.0, "error": reason}
        user = os.getenv("WAZUH_API_USER", "")
        password = os.getenv("WAZUH_API_PASSWORD", "")
        t0 = time.perf_counter()
        try:
            transport = httpx.HTTPTransport(verify=True, retries=0)
            if not is_lab_loopback:
                transport._pool._network_backend = _PinnedPublicSyncBackend()
            with httpx.Client(
                transport=transport, timeout=3.0, follow_redirects=False, trust_env=False
            ) as client:
                resp = client.get(
                    f"{safe_base}/security/user/authenticate",
                    auth=(user, password) if user else None,
                )
            lat = round((time.perf_counter() - t0) * 1000, 2)
            if len(resp.content) > _MAX_SIEM_HEALTH_BYTES:
                return {
                    "status": "BLOCKED_OVERSIZED_RESPONSE",
                    "latency_ms": lat,
                    "error": "Wazuh health response exceeded size cap.",
                }
            if resp.status_code < 400:
                return {"status": "HEALTHY", "latency_ms": lat, "error": None}
            return {
                "status": "UNREACHABLE",
                "latency_ms": lat,
                "error": f"HTTP {resp.status_code} from Wazuh API",
            }
        except Exception as exc:
            logger.warning(
                "wazuh_health_check_failed",
                integration=cfg.name,
                error=sanitize_exception_message(exc),
            )
            return {
                "status": "UNREACHABLE",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": f"Wazuh endpoint unreachable ({type(exc).__name__}).",
            }


class OpenSearchAdapter:
    """Adapter for formatting OpenSearch time-based indices, bulk NDJSON, and probing health."""

    @staticmethod
    def index_name_for_event(evt: SecurityEvent, prefix: str = "bankshield-events") -> str:
        day = evt.occurred_at.strftime("%Y.%m.%d")
        return f"{prefix}-{day}"

    @staticmethod
    def build_event_bulk_ndjson(
        events: list[SecurityEvent], prefix: str = "bankshield-events"
    ) -> str:
        lines: list[str] = []
        for evt in events:
            idx = OpenSearchAdapter.index_name_for_event(evt, prefix)
            lines.append(json.dumps({"index": {"_index": idx, "_id": evt.id}}))
            lines.append(
                json.dumps(
                    {
                        "@timestamp": evt.occurred_at.isoformat(),
                        "ingestion_timestamp": evt.ingestion_timestamp.isoformat()
                        if evt.ingestion_timestamp
                        else None,
                        "schema_version": evt.schema_version,
                        "event_type": evt.event_type,
                        "category": evt.category,
                        "severity": evt.severity,
                        "source_type": evt.source_type,
                        "source_name": evt.source_name,
                        "source_ip": evt.ip_address,
                        "destination_ip": evt.destination_ip,
                        "correlation_id": evt.correlation_id,
                        "summary": evt.summary,
                        "synthetic_label": evt.synthetic_label,
                    }
                )
            )
        return "\n".join(lines) + ("\n" if lines else "")

    @staticmethod
    def build_alert_doc(alert: SecurityAlert) -> dict[str, Any]:
        return {
            "@timestamp": alert.created_at.isoformat(),
            "alert_code": alert.alert_code,
            "rule_code": alert.rule_code,
            "rule_version": alert.rule_version,
            "title": alert.title,
            "severity": alert.severity,
            "status": alert.status,
            "classification": alert.classification,
            "occurrence_count": alert.occurrence_count,
            "dedup_fingerprint": alert.dedup_fingerprint,
        }

    @staticmethod
    def check_health(cfg: IntegrationConfiguration) -> dict[str, Any]:
        if not cfg.endpoint_url or not cfg.is_enabled:
            return {
                "status": "NOT_CONFIGURED",
                "latency_ms": 0.0,
                "error": "OpenSearch endpoint URL not configured or disabled (DB fallback active).",
            }
        if not cfg.verify_tls:
            return {
                "status": "BLOCKED_INSECURE_TLS",
                "latency_ms": 0.0,
                "error": (
                    "Disabling TLS verification on external OpenSearch endpoints is prohibited."
                ),
            }
        ok, reason, is_lab_loopback, safe_base = _validate_siem_endpoint(cfg.endpoint_url)
        if not ok or safe_base is None:
            return {"status": "BLOCKED_SSRF_GUARD", "latency_ms": 0.0, "error": reason}
        user = os.getenv("OPENSEARCH_USER", "")
        password = os.getenv("OPENSEARCH_PASSWORD", "")
        t0 = time.perf_counter()
        try:
            transport = httpx.HTTPTransport(verify=True, retries=0)
            if not is_lab_loopback:
                transport._pool._network_backend = _PinnedPublicSyncBackend()
            with httpx.Client(
                transport=transport, timeout=3.0, follow_redirects=False, trust_env=False
            ) as client:
                resp = client.get(
                    f"{safe_base}/_cluster/health",
                    auth=(user, password) if user else None,
                )
            lat = round((time.perf_counter() - t0) * 1000, 2)
            if len(resp.content) > _MAX_SIEM_HEALTH_BYTES:
                return {
                    "status": "BLOCKED_OVERSIZED_RESPONSE",
                    "latency_ms": lat,
                    "error": "OpenSearch health response exceeded size cap.",
                }
            if resp.status_code < 400:
                return {"status": "HEALTHY", "latency_ms": lat, "error": None}
            return {
                "status": "UNREACHABLE",
                "latency_ms": lat,
                "error": f"HTTP {resp.status_code} from OpenSearch",
            }
        except Exception as exc:
            logger.warning(
                "opensearch_health_check_failed",
                integration=cfg.name,
                error=sanitize_exception_message(exc),
            )
            return {
                "status": "UNREACHABLE",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": f"OpenSearch endpoint unreachable ({type(exc).__name__}).",
            }


def probe_integration_connection(db: Session, cfg: IntegrationConfiguration) -> IntegrationHealth:
    if cfg.integration_type == "WAZUH":
        res = WazuhAdapter.check_health(cfg)
    elif cfg.integration_type == "OPENSEARCH":
        res = OpenSearchAdapter.check_health(cfg)
    else:
        res = {"status": "NOT_CONFIGURED", "latency_ms": 0.0, "error": "Unsupported integration."}

    health = db.execute(
        select(IntegrationHealth).where(IntegrationHealth.integration_id == cfg.id)
    ).scalar_one_or_none()
    now = utc_now()
    if health is None:
        health = IntegrationHealth(
            integration_id=cfg.id,
            status=res["status"],
            latency_ms=res["latency_ms"],
            last_error=res["error"],
            checked_at=now,
        )
        db.add(health)
    else:
        health.status = res["status"]
        health.latency_ms = res["latency_ms"]
        health.last_error = res["error"]
        health.checked_at = now
    db.commit()
    db.refresh(health)
    return health
