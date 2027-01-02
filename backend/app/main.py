"""FastAPI entrypoint for BANK-SHIELD XDR."""

from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.logging import configure_logging, get_logger, sanitize_exception_message
from app.core.middleware import CorrelationAndSecurityMiddleware
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.telemetry_buffer import ensure_telemetry_worker, flush_telemetry_batch

logger = get_logger("bankshield.main")


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_logging(debug=settings.debug)
    is_testing = settings.app_env.lower() == "testing"
    if not is_testing:
        ensure_telemetry_worker(SessionLocal)
    logger.info(
        "bankshield_startup",
        version=settings.app_version,
        profile=settings.deployment_profile,
        simulation_mode=settings.simulation_mode,
    )
    yield
    if not is_testing:
        try:
            with SessionLocal() as s:
                flush_telemetry_batch(s, max_items=4096)
        except Exception as exc:
            logger.debug("telemetry_shutdown_flush_skipped", error=sanitize_exception_message(exc))
    logger.info("bankshield_shutdown")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Open-Source AI-Powered Banking Cyber Defense, Fraud Intelligence, "
            f"SIEM/XDR, and SOAR Incident Response Platform ({settings.operating_mode} Mode)."
        ),
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        redoc_url="/api/v1/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(CorrelationAndSecurityMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID", "Idempotency-Key"],
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": f"HTTP_{exc.status_code}",
                    "message": str(exc.detail),
                    "correlation_id": corr_id,
                    "details": [],
                }
            },
            headers=exc.headers or {},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        corr_id = getattr(request.state, "correlation_id", "unknown")
        safe_errors = []
        for err in jsonable_encoder(exc.errors()):
            if isinstance(err, dict):
                loc_str = ".".join(str(p).lower() for p in (err.get("loc") or ()))
                if any(
                    tok in loc_str
                    for tok in (
                        "password",
                        "secret",
                        "token",
                        "totp",
                        "code",
                        "pin",
                        "key",
                        "credential",
                        "authorization",
                    )
                ):
                    err = {k: v for k, v in err.items() if k != "input"}
            safe_errors.append(err)
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request payload failed schema validation.",
                    "correlation_id": corr_id,
                    "details": safe_errors,
                }
            },
        )

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics(
        _: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    ) -> PlainTextResponse:
        return PlainTextResponse(generate_latest().decode("utf-8"), media_type=CONTENT_TYPE_LATEST)

    app.include_router(api_v1_router)
    return app


app = create_app()
