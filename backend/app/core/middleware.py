"""Pure ASGI security headers, correlation ID, request size limit, and rate-limit middleware."""

import json
import re
import time
import uuid
from collections import defaultdict, deque
from typing import Any
from urllib.parse import parse_qsl

import structlog

from app.core.config import get_settings
from app.core.logging import get_logger, sanitize_exception_message
from app.core.telemetry_buffer import enqueue_api_telemetry

logger = get_logger("bankshield.middleware")

_SAFE_CORR_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MAX_RATE_BUCKET_IPS = 4096


class _BodyLimitExceeded(Exception):
    """Internal signal raised when streamed body chunks exceed max_request_body_bytes."""

_SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
    (
        b"content-security-policy",
        b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        b"img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        b"frame-ancestors 'none'; base-uri 'self'",
    ),
]


async def _send_json_error(
    send: Any,
    *,
    status_code: int,
    code: str,
    message: str,
    correlation_id: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(
        {
            "error": {
                "code": code,
                "message": message,
                "correlation_id": correlation_id,
                "details": [],
            }
        }
    ).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-correlation-id", correlation_id.encode("ascii")),
        *_SECURITY_HEADERS,
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class CorrelationAndSecurityMiddleware:
    """Pure ASGI middleware attaching X-Correlation-ID, size/rate guards, and OWASP headers."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._valkey_clients: dict[str, Any] = {}
        self._valkey_outage_logged: bool = False

    def _get_valkey_client(self, valkey_url: str) -> Any | None:
        if not valkey_url:
            return None
        cached = self._valkey_clients.get(valkey_url)
        if cached is not None:
            return cached
        try:
            import redis  # optional Profile B runtime dependency

            client = redis.Redis.from_url(
                valkey_url,
                socket_connect_timeout=0.4,
                socket_timeout=0.4,
                decode_responses=True,
            )
            self._valkey_clients[valkey_url] = client
            return client
        except ModuleNotFoundError:
            self._valkey_outage_logged = True
            return None
        except Exception as exc:
            if not self._valkey_outage_logged:
                logger.warning("valkey_client_unavailable", error=sanitize_exception_message(exc))
                self._valkey_outage_logged = True
            return None

    def _rate_tier_and_limits(
        self, path: str, method: str, base_limit: int, valkey_configured: bool, is_fallback: bool
    ) -> tuple[str, int]:
        """Compute bounded tier & limit so Valkey outages tighten auth/MFA/banking local caps."""
        if path.startswith(("/api/v1/auth/login", "/api/v1/auth/mfa", "/api/v1/auth/refresh")):
            if is_fallback and valkey_configured:
                return "sensitive_auth", max(5, min(base_limit, base_limit // 12))
            if valkey_configured:
                return "sensitive_auth", max(15, min(base_limit, base_limit // 4))
            return "sensitive_auth", max(15, base_limit)
        if method in {"POST", "PUT", "PATCH", "DELETE"} and path.startswith(
            (
                "/api/v1/transactions",
                "/api/v1/response",
                "/api/v1/fim/events",
                "/api/v1/users",
                "/api/v1/crypto",
                "/api/v1/agents",
            )
        ):
            if is_fallback and valkey_configured:
                return "privileged_banking", max(10, min(base_limit, base_limit // 6))
            if valkey_configured:
                return "privileged_banking", max(30, min(base_limit, base_limit // 2))
            return "privileged_banking", max(30, base_limit)
        return "general", base_limit

    def _check_valkey_rate_limit(
        self, valkey_url: str, tier: str, client_ip: str, limit: int
    ) -> bool | None:
        """Return True if allowed by Valkey, False if limited, or None to use local fallback."""
        client = self._get_valkey_client(valkey_url)
        if client is None:
            return None
        try:
            bucket = int(time.time() // 60)
            key = f"bsx:rl:{tier}:{client_ip}:{bucket}"
            pipe = client.pipeline()
            pipe.incr(key)
            pipe.expire(key, 65)
            results = pipe.execute()
            count = int(results[0])
            self._valkey_outage_logged = False
            return count <= limit
        except Exception as exc:
            self._valkey_clients.pop(valkey_url, None)
            if not self._valkey_outage_logged:
                logger.warning(
                    "valkey_rate_limit_fallback_local", error=sanitize_exception_message(exc)
                )
                self._valkey_outage_logged = True
            return None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        raw_headers = dict(scope.get("headers") or ())
        corr_raw = raw_headers.get(b"x-correlation-id")
        corr_candidate = corr_raw.decode("latin-1", errors="ignore").strip() if corr_raw else ""
        correlation_id = (
            corr_candidate
            if _SAFE_CORR_RE.match(corr_candidate)
            else f"req-{uuid.uuid4().hex[:16]}"
        )

        state = scope.setdefault("state", {})
        state["correlation_id"] = correlation_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id=correlation_id)

        content_len_raw = raw_headers.get(b"content-length")
        if content_len_raw and content_len_raw.isdigit():
            if int(content_len_raw) > settings.max_request_body_bytes:
                await _send_json_error(
                    send,
                    status_code=413,
                    code="PAYLOAD_TOO_LARGE",
                    message="Request payload exceeds maximum allowed size.",
                    correlation_id=correlation_id,
                )
                return

        client_tuple = scope.get("client")
        client_ip = client_tuple[0] if client_tuple else "unknown"
        req_path = str(scope.get("path", ""))
        req_method = str(scope.get("method", "GET")).upper()
        origin_raw = raw_headers.get(b"origin")
        if origin_raw and req_method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin_val = origin_raw.decode("latin-1", errors="ignore").strip().rstrip("/")
            host_raw = raw_headers.get(b"host")
            host_val = host_raw.decode("latin-1", errors="ignore").strip() if host_raw else ""
            same_origin = bool(host_val and origin_val in {f"http://{host_val}", f"https://{host_val}"})
            if origin_val and not same_origin and origin_val not in settings.cors_origin_list:
                await _send_json_error(
                    send,
                    status_code=403,
                    code="CSRF_ORIGIN_BLOCKED",
                    message="Cross-origin state-changing request rejected.",
                    correlation_id=correlation_id,
                )
                return
        valkey_url = settings.valkey_url.strip()
        valkey_configured = bool(valkey_url)
        vk_tier, vk_limit = self._rate_tier_and_limits(
            req_path,
            req_method,
            settings.rate_limit_requests_per_minute,
            valkey_configured,
            is_fallback=False,
        )
        valkey_allowed = self._check_valkey_rate_limit(valkey_url, vk_tier, client_ip, vk_limit)
        if valkey_allowed is False:
            await _send_json_error(
                send,
                status_code=429,
                code="RATE_LIMITED",
                message="Too many requests; please retry shortly.",
                correlation_id=correlation_id,
                extra_headers=[(b"retry-after", b"60")],
            )
            return
        if valkey_allowed is None:
            fb_tier, fb_limit = self._rate_tier_and_limits(
                req_path,
                req_method,
                settings.rate_limit_requests_per_minute,
                valkey_configured,
                is_fallback=True,
            )
            bucket_key = f"{fb_tier}:{client_ip}"
            now = time.monotonic()
            if (
                bucket_key not in self._rate_buckets
                and len(self._rate_buckets) >= _MAX_RATE_BUCKET_IPS
            ):
                # Evict stale or oldest IP bucket to bound memory growth
                stale_ips = [
                    ip for ip, dq in self._rate_buckets.items() if not dq or now - dq[-1] > 60.0
                ]
                for ip in stale_ips[:512]:
                    self._rate_buckets.pop(ip, None)
                if len(self._rate_buckets) >= _MAX_RATE_BUCKET_IPS:
                    oldest_ip = next(iter(self._rate_buckets))
                    self._rate_buckets.pop(oldest_ip, None)
            window = self._rate_buckets[bucket_key]
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= fb_limit:
                extra_hdrs = [(b"retry-after", b"60")]
                if valkey_configured and fb_tier != "general":
                    extra_hdrs.append((b"x-ratelimit-mode", b"valkey-fallback-restricted"))
                await _send_json_error(
                    send,
                    status_code=429,
                    code="RATE_LIMITED",
                    message="Too many requests; please retry shortly.",
                    correlation_id=correlation_id,
                    extra_headers=extra_hdrs,
                )
                return
            window.append(now)

        t_req_start = time.perf_counter()
        resp_status = 200
        resp_len = 0
        response_started = False
        body_too_large = False
        received_bytes = 0
        corr_bytes = correlation_id.encode("ascii", errors="replace")

        async def receive_wrapper() -> dict[str, Any]:
            nonlocal received_bytes, body_too_large
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                received_bytes += len(chunk)
                if received_bytes > settings.max_request_body_bytes:
                    body_too_large = True
                    raise _BodyLimitExceeded()
            return message

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal resp_status, resp_len, response_started
            if message.get("type") == "http.response.start":
                response_started = True
                resp_status = int(message.get("status", 200))
                hdrs: list[tuple[bytes, bytes]] = list(message.get("headers") or ())
                hdr_keys = {k.lower() for k, _ in hdrs}
                if b"x-correlation-id" not in hdr_keys:
                    hdrs.append((b"x-correlation-id", corr_bytes))
                for hk, hv in _SECURITY_HEADERS:
                    if hk not in hdr_keys:
                        hdrs.append((hk, hv))
                for hk, hv in hdrs:
                    if hk.lower() == b"content-length" and hv.isdigit():
                        resp_len = int(hv)
                message = {**message, "headers": hdrs}
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _BodyLimitExceeded:
            if body_too_large and not response_started:
                await _send_json_error(
                    send,
                    status_code=413,
                    code="PAYLOAD_TOO_LARGE",
                    message="Request payload exceeds maximum allowed size.",
                    correlation_id=correlation_id,
                )
                return
            raise

        req_path = str(scope.get("path", ""))
        if req_path.startswith("/api/v1/") and not req_path.endswith(("/stream", "/health")):
            try:
                dur_ms = (time.perf_counter() - t_req_start) * 1000.0
                actor = state.get("actor_email")
                ua = raw_headers.get(b"user-agent", b"").decode("latin-1", errors="replace")[:160]
                qs_raw = scope.get("query_string", b"").decode("latin-1", errors="replace")
                q_params = dict(parse_qsl(qs_raw, keep_blank_values=True)) if qs_raw else {}
                enqueue_api_telemetry(
                    method=str(scope.get("method", "GET")),
                    path=req_path,
                    status_code=resp_status,
                    duration_ms=dur_ms,
                    response_bytes=resp_len,
                    client_ip=client_ip,
                    actor_ref=actor,
                    user_agent=ua,
                    correlation_id=correlation_id,
                    query_params=q_params,
                )
            except Exception as exc:
                logger.debug("api_telemetry_skipped", error=sanitize_exception_message(exc))
