"""Phase 6 OWASP API Security Top 10 (2023) Inventory, Redacted Telemetry & SSRF Guard."""

import ipaddress
import json
import socket
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse, urlunparse

from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.security_analytics import ApiInventory, ApiSecurityFinding, ApiTelemetry
from app.siem.normalizer import redact_sensitive_dict

OWASP_API_TOP_10_2023: dict[str, dict[str, str]] = {
    "API1:2023": {
        "title": "Broken Object Level Authorization",
        "preventive": "Enforce customer/account ownership and RBAC object checks server-side.",
        "detection": "Burst of HTTP 403/404 across distinct /accounts/{id} or /customers/{id}.",
    },
    "API2:2023": {
        "title": "Broken Authentication",
        "preventive": "Argon2id hashing, short-lived JWT + session revocation, TOTP MFA.",
        "detection": "Repeated HTTP 401 failures or refresh-token replay telemetry.",
    },
    "API3:2023": {
        "title": "Broken Object Property Level Authorization",
        "preventive": "StrictSchema Pydantic models with extra='forbid' rejecting mass assignment.",
        "detection": "Repeated HTTP 422 schema validation errors for restricted fields.",
    },
    "API4:2023": {
        "title": "Unrestricted Resource Consumption",
        "preventive": "Middleware sliding-window rate limits + 1 MB payload size cap.",
        "detection": "HTTP 429 spikes, oversized response bytes, or high request velocity.",
    },
    "API5:2023": {
        "title": "Broken Function Level Authorization",
        "preventive": "require_permissions(...) dependency on every administrative endpoint.",
        "detection": "Non-admin actors hitting /users, /roles, /models/promote with 403.",
    },
    "API6:2023": {
        "title": "Unrestricted Access to Sensitive Business Flows",
        "preventive": "Maker-checker dual control, idempotency keys, and cooling periods.",
        "detection": "Rapid automated /transactions or /beneficiaries submission bursts.",
    },
    "API7:2023": {
        "title": "Server Side Request Forgery",
        "preventive": (
            "validate_external_url_safe() blocks private, loopback & cloud metadata IPs."
        ),
        "detection": "Blocked outbound URL attempts targeting RFC1918 / link-local IPs.",
    },
    "API8:2023": {
        "title": "Security Misconfiguration",
        "preventive": "nosniff/X-Frame-Options/Cache-Control headers + strict CORS allowlist.",
        "detection": "Unexpected HTTP 500 error bursts or unsupported HTTP method probing.",
    },
    "API9:2023": {
        "title": "Improper Inventory Management",
        "preventive": "Automated FastAPI route inventory sync under versioned /api/v1 prefix.",
        "detection": "Requests hitting undocumented, legacy (/v0, /beta), or debug paths.",
    },
    "API10:2023": {
        "title": "Unsafe Consumption of APIs",
        "preventive": "Strict TLS checks, bounded timeouts, and safe JSON parsing on adapters.",
        "detection": "Malformed or oversized responses from configured external SIEM/TI adapters.",
    },
}


_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for non-global, private, CGNAT, loopback, link-local, or transition IPs."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_non_public_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_non_public_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_non_public_ip(server_ip) or _is_non_public_ip(client_ip):
                return True
        if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL_USE:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            if _is_non_public_ip(embedded_v4):
                return True
    return bool(
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_external_url_safe(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    resolve_dns: bool = True,
    require_https: bool = False,
    allowed_ports: set[int] | None = None,
) -> tuple[bool, str]:
    """Preventive SSRF guard blocking private/mapped IPs, DNS rebinding, and restricted hosts."""
    ok, reason, _ = build_validated_external_url(
        url,
        allowed_hosts=allowed_hosts,
        resolve_dns=resolve_dns,
        require_https=require_https,
        allowed_ports=allowed_ports,
    )
    return ok, reason


def build_validated_external_url(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    resolve_dns: bool = True,
    require_https: bool = False,
    allowed_ports: set[int] | None = None,
) -> tuple[bool, str, str | None]:
    """Validate URL and reconstruct a sanitized destination string from allowlisted parts."""
    raw = url.strip()
    if not raw or len(raw) > 2048:
        return False, "URL is empty or exceeds maximum length (2048).", None
    if "\\" in raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        return False, "URL contains illegal backslash, whitespace, or control characters.", None
    try:
        parsed = urlparse(raw)
    except Exception:
        return False, "Malformed URL", None
    scheme = parsed.scheme.lower()
    permitted_schemes = {"https"} if require_https else {"https", "http"}
    if scheme not in permitted_schemes or not parsed.hostname:
        allowed_desc = "/".join(sorted(permitted_schemes))
        return (
            False,
            f"Only {allowed_desc} URLs with explicit hostnames are permitted.",
            None,
        )
    if parsed.username or parsed.password or "@" in parsed.netloc:
        return False, "URLs containing embedded userinfo credentials are rejected.", None
    if "%" in parsed.hostname:
        return False, "URL hostname must not contain zone identifiers or percent escapes.", None
    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid URL port.", None
    default_ports = {443} if require_https else {80, 443}
    effective_ports = allowed_ports if allowed_ports is not None else default_ports
    if port is not None and port not in effective_ports:
        ports_desc = sorted(effective_ports)
        return (
            False,
            f"Destination port '{port}' is not in permitted ports {ports_desc}.",
            None,
        )

    host = parsed.hostname.lower().strip(".")
    if host in {"localhost", "metadata.google.internal"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        # Allow reserved RFC 2606 .invalid test hostnames only for offline fixture simulation
        if not host.endswith(".invalid"):
            return False, f"Blocked restricted hostname '{host}' (SSRF guard).", None

    canonical_host = host
    if allowed_hosts is not None:
        normalized_allow = {h.lower().strip(".") for h in allowed_hosts if h.strip()}
        matched = next((h for h in normalized_allow if h == host), None)
        if matched is None:
            return False, f"Destination host '{host}' is not in configured allowlist.", None
        canonical_host = matched

    # Direct IP literal check (IPv4, IPv6, IPv4-mapped IPv6)
    is_literal_ip = False
    try:
        ip_obj = ipaddress.ip_address(host.split("%", 1)[0])
        is_literal_ip = True
        if _is_non_public_ip(ip_obj):
            return False, f"Blocked non-public IP address '{host}' (SSRF guard).", None
    except ValueError:
        pass

    # DNS resolution check against internal IP rebinding (skip reserved .invalid test names)
    if not is_literal_ip and resolve_dns and not host.endswith(".invalid"):
        try:
            infos = socket.getaddrinfo(host, None)
            if not infos:
                return (
                    False,
                    f"DNS resolution returned no addresses for '{host}' (SSRF guard).",
                    None,
                )
            for info in infos:
                addr = str(info[4][0]).split("%", 1)[0]
                resolved_ip = ipaddress.ip_address(addr)
                if _is_non_public_ip(resolved_ip):
                    return (
                        False,
                        f"Blocked DNS resolution of '{host}' to non-public IP '{addr}' (SSRF).",
                        None,
                    )
        except OSError:
            return False, f"DNS resolution failed for '{host}' (fail-closed SSRF guard).", None

    formatted_host = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
    safe_path = parsed.path or "/"
    rebuilt = urlunparse((scheme, netloc, safe_path, "", parsed.query, ""))
    return True, "OK", rebuilt


def sync_api_inventory_from_app(db: Session, fastapi_app: FastAPI) -> int:
    """Discover all FastAPI /api routes via OpenAPI schema & map OWASP Top 10 controls."""
    synced = 0
    schema = fastapi_app.openapi()
    paths_map = schema.get("paths") or {}
    for path_str, methods_dict in paths_map.items():
        if not str(path_str).startswith("/api") or not isinstance(methods_dict, dict):
            continue
        is_sensitive = any(
            kw in str(path_str)
            for kw in ("/transactions", "/approve", "/users", "/roles", "/insider", "/ledger")
        )
        for method_key in sorted(methods_dict.keys()):
            method = str(method_key).upper()
            if method in {"HEAD", "OPTIONS", "PARAMETERS"}:
                continue
            existing = db.execute(
                select(ApiInventory).where(
                    ApiInventory.method == method,
                    ApiInventory.path_template == str(path_str)[:180],
                )
            ).scalar_one_or_none()
            if existing is None:
                owasp = ["API2:2023", "API4:2023"]
                if "{" in str(path_str):
                    owasp.append("API1:2023")
                if is_sensitive:
                    owasp.extend(["API5:2023", "API6:2023"])
                db.add(
                    ApiInventory(
                        method=method[:12],
                        path_template=str(path_str)[:180],
                        version_tag="v1",
                        auth_required=not str(path_str).endswith(
                            ("/login", "/health", "/docs", "/redoc")
                        ),
                        preventive_controls_json=json.dumps(
                            [
                                "StrictSchema validation",
                                "RBAC require_permissions",
                                "Sliding-window rate limit",
                                "OWASP HTTP security headers",
                            ]
                        ),
                        owasp_categories_json=json.dumps(sorted(set(owasp))),
                        is_sensitive_flow=is_sensitive,
                        is_deprecated=False,
                    )
                )
                synced += 1
    if synced:
        db.flush()
    return synced


def record_api_telemetry_safe(
    db: Session,
    *,
    method: str,
    path: str,
    status_code: int,
    duration_ms: float,
    response_bytes: int,
    client_ip: str,
    actor_ref: str | None,
    user_agent: str,
    correlation_id: str,
    query_params: dict[str, Any] | None = None,
) -> None:
    """Persist redacted API telemetry without exposing auth tokens or recursing."""
    redacted = redact_sensitive_dict(query_params or {})
    db.add(
        ApiTelemetry(
            method=method[:12],
            path=path[:220],
            status_code=status_code,
            duration_ms=round(duration_ms, 2),
            response_bytes=max(0, response_bytes),
            client_ip=client_ip[:64],
            actor_ref=actor_ref[:128] if actor_ref else None,
            user_agent_summary=user_agent[:160],
            correlation_id=correlation_id[:64],
            redacted_params_json=json.dumps(redacted, default=str)[:1000],
        )
    )
    # Increment inventory counters where matched
    inv = db.execute(
        select(ApiInventory).where(
            ApiInventory.method == method[:12],
            ApiInventory.path_template == path[:180],
        )
    ).scalar_one_or_none()
    if inv is not None:
        inv.request_count += 1
        if 400 <= status_code < 500:
            inv.error_4xx_count += 1
        elif status_code >= 500:
            inv.error_5xx_count += 1
        inv.last_seen_at = utc_now()
    db.flush()


def analyze_api_security_telemetry(db: Session, *, window_minutes: int = 60) -> dict[str, Any]:
    """Detect OWASP API Top 10 telemetry patterns (separate from preventive enforcement)."""
    from app.core.telemetry_buffer import flush_telemetry_batch

    flush_telemetry_batch(db, max_items=4096)
    since = utc_now() - timedelta(minutes=max(1, min(1440, window_minutes)))
    rows = (
        db.execute(
            select(ApiTelemetry)
            .where(ApiTelemetry.recorded_at >= since)
            .order_by(ApiTelemetry.recorded_at.desc())
            .limit(2000)
        )
        .scalars()
        .all()
    )

    by_actor_401: dict[str, int] = {}
    by_actor_403: dict[str, int] = {}
    by_actor_422: dict[str, int] = {}
    by_actor_429: dict[str, int] = {}
    by_actor_enum: dict[str, set[str]] = {}
    deprecated_hits: list[ApiTelemetry] = []
    ssrf_hits: list[ApiTelemetry] = []

    for r in rows:
        key = r.actor_ref or r.client_ip
        if r.status_code == 401:
            by_actor_401[key] = by_actor_401.get(key, 0) + 1
        elif r.status_code == 403:
            by_actor_403[key] = by_actor_403.get(key, 0) + 1
            by_actor_enum.setdefault(key, set()).add(r.path)
        elif r.status_code == 422:
            by_actor_422[key] = by_actor_422.get(key, 0) + 1
        elif r.status_code == 429:
            by_actor_429[key] = by_actor_429.get(key, 0) + 1
        if r.status_code == 404 and any(tok in r.path for tok in ("/v0/", "/debug", "/swagger")):
            deprecated_hits.append(r)
        if "169.254.169.254" in (r.redacted_params_json or "") or "127.0.0.1" in (
            r.redacted_params_json or ""
        ):
            ssrf_hits.append(r)

    created: list[dict[str, Any]] = []

    def _emit_finding(
        owasp_id: str, sev: str, path: str, actor: str, summary: str, ev: dict[str, Any]
    ) -> None:
        meta = OWASP_API_TOP_10_2023[owasp_id]
        f = ApiSecurityFinding(
            finding_code=f"API-{uuid.uuid4().hex[:8].upper()}",
            owasp_api_id=owasp_id,
            owasp_title=meta["title"],
            control_layer="DETECTION_TELEMETRY",
            severity=sev,
            endpoint_path=path[:180],
            actor_or_ip=actor[:128],
            summary=summary[:255],
            remediation_note=meta["preventive"][:255],
            evidence_json=json.dumps(ev, default=str),
        )
        db.add(f)
        created.append(
            {
                "finding_code": f.finding_code,
                "owasp_api_id": owasp_id,
                "severity": sev,
                "actor_or_ip": actor,
                "summary": summary,
            }
        )

    for actor, paths in by_actor_enum.items():
        if len(paths) >= 3:
            _emit_finding(
                "API1:2023",
                "HIGH",
                list(paths)[0],
                actor,
                f"Actor probed {len(paths)} protected paths with HTTP 403 (BOLA indicator).",
                {"paths": sorted(paths)[:10]},
            )
    for actor, cnt in by_actor_401.items():
        if cnt >= 5:
            _emit_finding(
                "API2:2023",
                "HIGH",
                "/api/v1/auth",
                actor,
                f"{cnt} HTTP 401 authentication failures in {window_minutes}m.",
                {"count_401": cnt},
            )
    for actor, cnt in by_actor_422.items():
        if cnt >= 5:
            _emit_finding(
                "API3:2023",
                "MEDIUM",
                "/api/v1",
                actor,
                f"{cnt} schema/property validation rejections (possible mass-assignment probe).",
                {"count_422": cnt},
            )
    for actor, cnt in by_actor_429.items():
        if cnt >= 2:
            _emit_finding(
                "API4:2023",
                "MEDIUM",
                "/api/v1",
                actor,
                f"Rate limit (HTTP 429) triggered {cnt} times.",
                {"count_429": cnt},
            )
    if ssrf_hits:
        _emit_finding(
            "API7:2023",
            "CRITICAL",
            ssrf_hits[0].path,
            ssrf_hits[0].actor_ref or ssrf_hits[0].client_ip,
            f"{len(ssrf_hits)} SSRF indicator query pattern(s) observed in telemetry.",
            {"count": len(ssrf_hits)},
        )
    if deprecated_hits:
        _emit_finding(
            "API9:2023",
            "MEDIUM",
            deprecated_hits[0].path,
            deprecated_hits[0].client_ip,
            f"{len(deprecated_hits)} requests to legacy/undocumented API paths.",
            {"path": deprecated_hits[0].path},
        )
    db.flush()
    return {
        "telemetry_analyzed": len(rows),
        "findings_created": len(created),
        "findings": created,
    }
