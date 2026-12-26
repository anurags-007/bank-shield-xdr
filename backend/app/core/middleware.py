"""Security headers, correlation ID, request size limit, and rate-limit middleware."""

import time
import uuid
from collections import defaultdict, deque

import structlog
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.database import get_db
from app.core.logging import get_logger
from app.security_analytics.api_security import record_api_telemetry_safe

logger = get_logger("bankshield.middleware")


class CorrelationAndSecurityMiddleware(BaseHTTPMiddleware):
    """Attach X-Correlation-ID, enforce body size & rate limits, add OWASP security headers."""

    def __init__(self, app):
        super().__init__(app)
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = get_settings()
        correlation_id = request.headers.get("X-Correlation-ID") or f"req-{uuid.uuid4().hex[:16]}"
        request.state.correlation_id = correlation_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id=correlation_id)

        # Request body size guard
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit():
            if int(content_length) > settings.max_request_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": "Request payload exceeds maximum allowed size.",
                            "correlation_id": correlation_id,
                            "details": [],
                        }
                    },
                )

        # Simple sliding-window in-memory rate limiter (Profile A fallback; Valkey in B/C)
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = self._rate_buckets[client_ip]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= settings.rate_limit_requests_per_minute:
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "RATE_LIMITED",
                        "message": "Too many requests; please retry shortly.",
                        "correlation_id": correlation_id,
                        "details": [],
                    }
                },
                headers={"X-Correlation-ID": correlation_id, "Retry-After": "60"},
            )
        window.append(now)

        t_req_start = time.perf_counter()
        response = await call_next(request)
        dur_ms = (time.perf_counter() - t_req_start) * 1000.0
        response.headers["X-Correlation-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"

        req_path = request.url.path
        if req_path.startswith("/api/v1/") and not req_path.endswith(("/stream", "/health")):
            try:
                db_provider = request.app.dependency_overrides.get(get_db, get_db)
                db_gen = db_provider()
                db_sess = next(db_gen)
                try:
                    actor = getattr(request.state, "actor_email", None)
                    resp_len = int(response.headers.get("content-length") or 0)
                    record_api_telemetry_safe(
                        db_sess,
                        method=request.method,
                        path=req_path,
                        status_code=response.status_code,
                        duration_ms=dur_ms,
                        response_bytes=resp_len,
                        client_ip=client_ip,
                        actor_ref=actor,
                        user_agent=request.headers.get("user-agent", "")[:160],
                        correlation_id=correlation_id,
                        query_params=dict(request.query_params),
                    )
                    db_sess.commit()
                finally:
                    next(db_gen, None)
            except Exception as exc:
                logger.debug("api_telemetry_skipped", error=str(exc))
        return response
