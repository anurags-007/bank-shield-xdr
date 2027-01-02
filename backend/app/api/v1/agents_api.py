"""Live Endpoint Agent Registration, Heartbeat Monitoring & Asset Inventory APIs."""

import json
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.database import get_db
from app.core.events import emit_security_event
from app.core.rbac import (
    AuthenticatedPrincipal,
    bearer_scheme,
    get_current_principal,
    require_permissions,
)
from app.core.security import hash_token, utc_now
from app.core.tenant import apply_pg_tenant_rls_context, resolve_effective_org_id
from app.models.endpoint_telemetry import (
    AgentEnrollmentToken,
    AgentHeartbeat,
    AssetNetworkSocket,
    AssetProcessSnapshot,
    AssetSoftwarePackage,
    EndpointAgent,
)
from app.models.iam import User
from app.models.security_analytics import EndpointInventory
from app.siem.normalizer import redact_sensitive_dict, sanitize_text

router = APIRouter(prefix="/agents", tags=["Endpoint Agents & Host Inventory"])

_SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")


@dataclass(slots=True)
class IngestActor:
    user_id: str | None
    user_email: str
    roles: list[str]
    agent: EndpointAgent | None = None
    org_id: str = "default-org"


def resolve_ingest_actor(required_permission: str):
    """Authenticate either a scoped per-agent credential (`bsxag_...`) or a human JWT principal."""

    def _resolver(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
        db: Annotated[Session, Depends(get_db)],
    ) -> IngestActor:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Bearer authentication token.",
            )
        raw_tok = credentials.credentials.strip()
        if raw_tok.startswith("bsxag_"):
            digest = hash_token(raw_tok)
            ag = db.execute(
                select(EndpointAgent).where(EndpointAgent.credential_hash == digest)
            ).scalar_one_or_none()
            if ag is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or superseded agent credential.",
                )
            now = utc_now()
            if ag.is_revoked:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Endpoint agent credential has been revoked.",
                )
            if ag.credential_expires_at is not None:
                exp = (
                    ag.credential_expires_at.replace(tzinfo=UTC)
                    if ag.credential_expires_at.tzinfo is None
                    else ag.credential_expires_at.astimezone(UTC)
                )
                if exp <= now:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=(
                            "Endpoint agent credential has expired; "
                            "re-enrollment or rotation required."
                        ),
                    )
            request.state.actor_email = f"agent:{ag.agent_id}"
            request.state.actor_user_id = ag.registered_by_user_id or ag.agent_id
            agent_org = getattr(ag, "org_id", None) or "default-org"
            apply_pg_tenant_rls_context(db, agent_org)
            return IngestActor(
                user_id=ag.registered_by_user_id,
                user_email=f"agent:{ag.agent_id}",
                roles=["endpoint_agent"],
                agent=ag,
                org_id=agent_org,
            )

        principal = get_current_principal(request, credentials, db)
        checker = require_permissions(required_permission)
        principal = checker(request, principal, db)
        return IngestActor(
            user_id=principal.user.id,
            user_email=principal.user.email,
            roles=principal.roles,
            agent=None,
            org_id=principal.org_id,
        )

    return _resolver


def _validate_agent_id_value(v: str) -> str:
    s = v.strip()
    if not _SAFE_AGENT_ID_RE.fullmatch(s):
        raise ValueError("agent_id must match ^[A-Za-z0-9._-]{3,80}$")
    return s


def _assert_agent_access(
    db: Session,
    *,
    row: EndpointAgent | None,
    actor: IngestActor,
    requested_agent_id: str,
    correlation_id: str,
) -> None:
    """Enforce strict agent self-identity and prevent cross-actor agent hijacking."""
    if actor.agent is not None:
        if actor.agent.agent_id != requested_agent_id:
            record_audit_log(
                db,
                actor_user_id=actor.user_id,
                actor_email=actor.user_email,
                action="ENDPOINT_AGENT_IMPERSONATION_BLOCKED",
                resource_type="endpoint_agent",
                resource_id=requested_agent_id,
                outcome="DENIED",
                correlation_id=correlation_id,
                details={"authenticated_agent_id": actor.agent.agent_id},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Agent credential cannot impersonate a different agent_id.",
            )
        if row is not None and row.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Endpoint agent is revoked.",
            )
        return

    if row is None:
        return
    if row.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Endpoint agent has been revoked and must re-enroll.",
        )
    if row.registered_by_user_id is None:
        row.registered_by_user_id = actor.user_id
        return
    if row.registered_by_user_id == actor.user_id or "super_admin" in actor.roles:
        return
    record_audit_log(
        db,
        actor_user_id=actor.user_id,
        actor_email=actor.user_email,
        action="ENDPOINT_AGENT_IMPERSONATION_BLOCKED",
        resource_type="endpoint_agent",
        resource_id=row.agent_id,
        outcome="DENIED",
        correlation_id=correlation_id,
        details={"expected_owner_id": row.registered_by_user_id},
    )
    db.commit()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Agent identity belongs to a different registered principal.",
    )


class StrictAgentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChannelCapabilityIn(StrictAgentModel):
    channel: str = Field(min_length=1, max_length=120)
    status: str = Field(min_length=2, max_length=32)
    detail: str = Field(default="", max_length=255)


class AgentRegisterRequest(StrictAgentModel):
    agent_id: str = Field(min_length=3, max_length=80)

    @field_validator("agent_id")
    @classmethod
    def _chk_agent_id(cls, v: str) -> str:
        return _validate_agent_id_value(v)
    hostname: str = Field(min_length=1, max_length=128)
    os_family: str = Field(min_length=2, max_length=32)
    os_version: str = Field(default="UNKNOWN", max_length=160)
    arch: str = Field(default="amd64", max_length=32)
    agent_version: str = Field(default="2.1.0-go", max_length=48)
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    capabilities: list[ChannelCapabilityIn] = Field(default_factory=list, max_length=40)
    collect_modules: list[str] = Field(default_factory=list, max_length=20)
    started_at_utc: str | None = None


class CreateEnrollmentTokenRequest(StrictAgentModel):
    agent_id_hint: str | None = Field(default=None, min_length=3, max_length=80)
    ttl_minutes: int = Field(default=15, ge=1, le=1440)

    @field_validator("agent_id_hint")
    @classmethod
    def _chk_hint(cls, v: str | None) -> str | None:
        return _validate_agent_id_value(v) if v is not None else None


class AgentEnrollRequest(StrictAgentModel):
    enrollment_token: str = Field(min_length=20, max_length=256)
    agent_id: str = Field(min_length=3, max_length=80)
    hostname: str = Field(min_length=1, max_length=128)
    os_family: str = Field(min_length=2, max_length=32)
    os_version: str = Field(default="UNKNOWN", max_length=160)
    arch: str = Field(default="amd64", max_length=32)
    agent_version: str = Field(default="2.1.0-go", max_length=48)
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    capabilities: list[ChannelCapabilityIn] = Field(default_factory=list, max_length=40)
    collect_modules: list[str] = Field(default_factory=list, max_length=20)
    credential_ttl_days: int = Field(default=30, ge=1, le=90)

    @field_validator("agent_id")
    @classmethod
    def _chk_enroll_agent_id(cls, v: str) -> str:
        return _validate_agent_id_value(v)


class AgentRotateCredentialRequest(StrictAgentModel):
    agent_id: str | None = Field(default=None, min_length=3, max_length=80)
    ttl_days: int = Field(default=30, ge=1, le=90)

    @field_validator("agent_id")
    @classmethod
    def _chk_rot_agent_id(cls, v: str | None) -> str | None:
        return _validate_agent_id_value(v) if v is not None else None


class AgentRevokeRequest(StrictAgentModel):
    reason: str = Field(default="REVOKED_BY_ADMIN", min_length=3, max_length=160)


class AgentHeartbeatRequest(StrictAgentModel):
    agent_id: str = Field(min_length=3, max_length=80)

    @field_validator("agent_id")
    @classmethod
    def _chk_agent_id(cls, v: str) -> str:
        return _validate_agent_id_value(v)
    hostname: str = Field(default="", max_length=128)
    os_family: str = Field(default="", max_length=32)
    status: str = Field(default="ONLINE", max_length=24)
    uptime_seconds: int = Field(default=0, ge=0)
    queue_depth: int = Field(default=0, ge=0)
    spool_pending: int = Field(default=0, ge=0)
    forwarded_total: int = Field(default=0, ge=0)
    dlq_total: int = Field(default=0, ge=0)
    goroutines: int = Field(default=0, ge=0)
    heap_alloc_bytes: int = Field(default=0, ge=0)
    cpu_percent_est: float = Field(default=0.0, ge=0.0, le=100.0)
    memory_used_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    disk_used_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    channels: list[ChannelCapabilityIn] = Field(default_factory=list, max_length=40)
    timestamp_utc: str | None = None


class ProcessMetaIn(StrictAgentModel):
    pid: int = Field(ge=0)
    ppid: int = Field(default=0, ge=0)
    name: str = Field(min_length=1, max_length=128)
    executable: str = Field(default="", max_length=220)
    command_line_redacted: str = Field(default="", max_length=200)
    username: str = Field(default="", max_length=80)


class ServiceMetaIn(StrictAgentModel):
    name: str = Field(min_length=1, max_length=100)
    display_name: str = Field(default="", max_length=140)
    status: str = Field(default="UNKNOWN", max_length=32)
    start_mode: str = Field(default="", max_length=32)


class SoftwareItemIn(StrictAgentModel):
    name: str = Field(min_length=1, max_length=160)
    version: str = Field(default="unknown", max_length=80)
    publisher: str = Field(default="", max_length=128)
    package_source: str = Field(default="os_package", max_length=32)


class NetworkSocketIn(StrictAgentModel):
    protocol: str = Field(min_length=2, max_length=16)
    local_addr: str = Field(min_length=1, max_length=64)
    local_port: int = Field(ge=0, le=65535)
    remote_addr: str = Field(default="", max_length=64)
    remote_port: int = Field(default=0, ge=0, le=65535)
    state: str = Field(default="", max_length=24)
    pid: int = Field(default=0, ge=0)


class SecurityPostureIn(StrictAgentModel):
    firewall_enabled: str = Field(default="UNKNOWN", max_length=24)
    av_enabled: str = Field(default="UNKNOWN", max_length=24)
    realtime_protection: str = Field(default="UNKNOWN", max_length=24)
    auditd_active: str = Field(default="UNKNOWN", max_length=24)
    detail: str = Field(default="", max_length=255)


class ResourceMetricsIn(StrictAgentModel):
    cpu_count: int = Field(default=1, ge=0, le=1024)
    goroutines: int = Field(default=0, ge=0)
    heap_alloc_bytes: int = Field(default=0, ge=0)
    sys_memory_total_mb: float = Field(default=0.0, ge=0.0)
    sys_memory_used_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    disk_used_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    load_avg_1m: float = Field(default=0.0)
    uptime_seconds: int = Field(default=0, ge=0)


class AgentInventoryRequest(StrictAgentModel):
    agent_id: str = Field(min_length=3, max_length=80)

    @field_validator("agent_id")
    @classmethod
    def _chk_agent_id(cls, v: str) -> str:
        return _validate_agent_id_value(v)
    hostname: str = Field(min_length=1, max_length=128)
    os_family: str = Field(min_length=2, max_length=32)
    os_version: str = Field(default="UNKNOWN", max_length=160)
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    collected_at_utc: str | None = None
    resources: ResourceMetricsIn = Field(default_factory=ResourceMetricsIn)
    security_posture: SecurityPostureIn = Field(default_factory=SecurityPostureIn)
    processes: list[ProcessMetaIn] = Field(default_factory=list, max_length=250)
    services: list[ServiceMetaIn] = Field(default_factory=list, max_length=250)
    software: list[SoftwareItemIn] = Field(default_factory=list, max_length=400)
    sockets: list[NetworkSocketIn] = Field(default_factory=list, max_length=250)
    channels: list[ChannelCapabilityIn] = Field(default_factory=list, max_length=40)


def compute_honest_agent_status(
    last_hb: datetime | None, recorded_status: str, *, is_revoked: bool = False
) -> str:
    """Compute true runtime health status based on revocation and heartbeat freshness."""
    if is_revoked or recorded_status.upper() == "REVOKED":
        return "REVOKED"
    if last_hb is None:
        return "OFFLINE"
    hb_utc = last_hb.replace(tzinfo=UTC) if last_hb.tzinfo is None else last_hb.astimezone(UTC)
    age = (utc_now() - hb_utc).total_seconds()
    if age > 300:
        return "OFFLINE"
    if age > 90:
        return "STALE"
    return "DEGRADED" if recorded_status.upper() == "DEGRADED" else "ONLINE"


def _upsert_endpoint_inventory(
    db: Session, *, hostname: str, os_family: str, ip_address: str, status_str: str
) -> EndpointInventory:
    ep = db.execute(
        select(EndpointInventory).where(EndpointInventory.hostname == hostname)
    ).scalar_one_or_none()
    now = utc_now()
    if ep is None:
        ep = EndpointInventory(
            hostname=sanitize_text(hostname, 128),
            os_family=sanitize_text(os_family.upper(), 32),
            agent_type="GO_TELEMETRY_AGENT",
            agent_status=status_str,
            ip_address=sanitize_text(ip_address, 64),
            last_seen_at=now,
        )
        db.add(ep)
        db.flush()
    else:
        ep.agent_type = "GO_TELEMETRY_AGENT"
        ep.agent_status = status_str
        ep.os_family = sanitize_text(os_family.upper(), 32)
        ep.ip_address = sanitize_text(ip_address, 64)
        ep.last_seen_at = now
    return ep


@router.post("/enrollment-tokens", status_code=status.HTTP_201_CREATED)
def create_agent_enrollment_token(
    payload: CreateEnrollmentTokenRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not ("super_admin" in principal.roles or "soc_manager" in principal.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super_admin or soc_manager may issue agent enrollment tokens.",
        )
    now = utc_now()
    raw_tok = f"bsxenroll_{secrets.token_urlsafe(32)}"
    exp = now + timedelta(minutes=payload.ttl_minutes)
    rec = AgentEnrollmentToken(
        token_hash=hash_token(raw_tok),
        agent_id_hint=payload.agent_id_hint,
        created_by_user_id=principal.user.id,
        expires_at=exp,
        created_at=now,
    )
    db.add(rec)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ENDPOINT_ENROLLMENT_TOKEN_ISSUED",
        resource_type="agent_enrollment_token",
        resource_id=rec.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "agent-enroll-issue"),
        details={"agent_id_hint": payload.agent_id_hint, "ttl_minutes": payload.ttl_minutes},
    )
    db.commit()
    return {
        "id": rec.id,
        "enrollment_token": raw_tok,
        "agent_id_hint": rec.agent_id_hint,
        "expires_at": exp.isoformat(),
    }


@router.get("/enrollment-tokens")
def list_agent_enrollment_tokens(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict[str, Any]]:
    now = utc_now()
    rows = (
        db.execute(
            select(AgentEnrollmentToken).order_by(AgentEnrollmentToken.created_at.desc()).limit(50)
        )
        .scalars()
        .all()
    )
    out = []
    for r in rows:
        exp = (
            r.expires_at.replace(tzinfo=UTC)
            if r.expires_at.tzinfo is None
            else r.expires_at.astimezone(UTC)
        )
        if r.is_revoked:
            st = "REVOKED"
        elif r.used_at is not None:
            st = "USED"
        elif exp <= now:
            st = "EXPIRED"
        else:
            st = "ACTIVE"
        out.append(
            {
                "id": r.id,
                "agent_id_hint": r.agent_id_hint,
                "status": st,
                "used_by_agent_id": r.used_by_agent_id,
                "expires_at": exp.isoformat(),
                "used_at": r.used_at.isoformat() if r.used_at else None,
                "created_at": r.created_at.isoformat(),
            }
        )
    return out


@router.post("/enrollment-tokens/{token_id}/revoke")
def revoke_enrollment_token(
    token_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not ("super_admin" in principal.roles or "soc_manager" in principal.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super_admin or soc_manager may revoke enrollment tokens.",
        )
    rec = db.get(AgentEnrollmentToken, token_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Enrollment token not found.")
    rec.is_revoked = True
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ENDPOINT_ENROLLMENT_TOKEN_REVOKED",
        resource_type="agent_enrollment_token",
        resource_id=token_id,
        outcome="SUCCESS",
        correlation_id=getattr(request.state, "correlation_id", "agent-enroll-revoke"),
    )
    db.commit()
    return {"id": token_id, "status": "REVOKED"}


@router.post("/enroll", status_code=status.HTTP_200_OK)
def enroll_endpoint_agent(
    payload: AgentEnrollRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Exchange a single-use administrator enrollment token for a scoped per-agent credential."""
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-enroll")
    tok_digest = hash_token(payload.enrollment_token.strip())
    tok_row = db.execute(
        select(AgentEnrollmentToken).where(AgentEnrollmentToken.token_hash == tok_digest)
    ).scalar_one_or_none()
    if tok_row is None or tok_row.is_revoked or tok_row.used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, already consumed, or revoked enrollment token.",
        )
    exp = (
        tok_row.expires_at.replace(tzinfo=UTC)
        if tok_row.expires_at.tzinfo is None
        else tok_row.expires_at.astimezone(UTC)
    )
    if exp <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Enrollment token has expired.",
        )
    clean_agent_id = sanitize_text(payload.agent_id, 80)
    if tok_row.agent_id_hint and tok_row.agent_id_hint != clean_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enrollment token is bound to a different agent_id.",
        )

    # Atomic single-use consumption preventing concurrent enrollment races
    upd = db.execute(
        update(AgentEnrollmentToken)
        .where(
            AgentEnrollmentToken.id == tok_row.id,
            AgentEnrollmentToken.used_at.is_(None),
            AgentEnrollmentToken.is_revoked.is_(False),
        )
        .values(used_at=now, used_by_agent_id=clean_agent_id)
    )
    if upd.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Enrollment token was already consumed.",
        )

    clean_host = sanitize_text(payload.hostname, 128)
    clean_os = sanitize_text(payload.os_family.upper(), 32)
    ep = _upsert_endpoint_inventory(
        db,
        hostname=clean_host,
        os_family=clean_os,
        ip_address=payload.ip_address,
        status_str="ONLINE",
    )
    caps_data = [
        {
            "channel": sanitize_text(c.channel, 120),
            "status": c.status.upper(),
            "detail": sanitize_text(c.detail, 255),
        }
        for c in payload.capabilities
    ]
    modules_json = json.dumps([sanitize_text(m, 48) for m in payload.collect_modules])
    raw_cred = f"bsxag_{secrets.token_urlsafe(36)}"
    cred_exp = now + timedelta(days=payload.credential_ttl_days)

    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == clean_agent_id)
    ).scalar_one_or_none()
    issuer = db.get(User, tok_row.created_by_user_id)
    issuer_org = (getattr(issuer, "org_id", None) if issuer is not None else None) or "default-org"
    if row is None:
        row = EndpointAgent(
            org_id=issuer_org,
            agent_id=clean_agent_id,
            hostname=clean_host,
            os_family=clean_os,
            os_version=sanitize_text(payload.os_version, 160),
            arch=sanitize_text(payload.arch, 32),
            agent_version=sanitize_text(payload.agent_version, 48),
            ip_address=sanitize_text(payload.ip_address, 64),
            status="ONLINE",
            capabilities_json=json.dumps(caps_data),
            collect_modules_json=modules_json,
            endpoint_inventory_id=ep.id,
            registered_by_user_id=tok_row.created_by_user_id,
            credential_hash=hash_token(raw_cred),
            credential_version=1,
            credential_expires_at=cred_exp,
            is_revoked=False,
            registered_at=now,
            last_heartbeat_at=now,
        )
        db.add(row)
    else:
        row.hostname = clean_host
        row.os_family = clean_os
        row.os_version = sanitize_text(payload.os_version, 160)
        row.arch = sanitize_text(payload.arch, 32)
        row.agent_version = sanitize_text(payload.agent_version, 48)
        row.ip_address = sanitize_text(payload.ip_address, 64)
        row.status = "ONLINE"
        row.capabilities_json = json.dumps(caps_data)
        row.collect_modules_json = modules_json
        row.endpoint_inventory_id = ep.id
        row.registered_by_user_id = tok_row.created_by_user_id
        row.credential_hash = hash_token(raw_cred)
        row.credential_version = int(row.credential_version) + 1
        row.credential_expires_at = cred_exp
        row.is_revoked = False
        row.revoked_at = None
        row.revoked_reason = None
        row.last_heartbeat_at = now

    record_audit_log(
        db,
        actor_user_id=tok_row.created_by_user_id,
        actor_email=f"agent:{clean_agent_id}",
        action="ENDPOINT_AGENT_ENROLLED",
        resource_type="endpoint_agent",
        resource_id=clean_agent_id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=corr_id,
        details={
            "hostname": clean_host,
            "os_family": clean_os,
            "credential_version": row.credential_version,
            "enrollment_token_id": tok_row.id,
        },
    )
    emit_security_event(
        db,
        event_type="ENDPOINT_AGENT_ENROLLED",
        category="ENDPOINT",
        severity="INFO",
        summary=f"Endpoint agent {clean_agent_id} enrolled on {clean_host} ({clean_os})",
        correlation_id=corr_id,
        actor_user_id=tok_row.created_by_user_id,
        ip_address=sanitize_text(payload.ip_address, 64),
        is_synthetic=False,
    )
    db.commit()
    return {
        "agent_id": row.agent_id,
        "agent_credential": raw_cred,
        "credential_version": row.credential_version,
        "credential_expires_at": cred_exp.isoformat(),
        "endpoint_inventory_id": ep.id,
        "status": "ONLINE",
    }


@router.post("/credentials/rotate", status_code=status.HTTP_200_OK)
def rotate_agent_credential(
    payload: AgentRotateCredentialRequest,
    request: Request,
    actor: Annotated[IngestActor, Depends(resolve_ingest_actor("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-cred-rotate")
    target_id = (
        actor.agent.agent_id
        if (actor.agent is not None and not payload.agent_id)
        else payload.agent_id
    )
    if not target_id:
        raise HTTPException(status_code=400, detail="agent_id is required.")
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == target_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Endpoint agent not found.")
    _assert_agent_access(
        db, row=row, actor=actor, requested_agent_id=target_id, correlation_id=corr_id
    )
    new_cred = f"bsxag_{secrets.token_urlsafe(36)}"
    cred_exp = now + timedelta(days=payload.ttl_days)
    row.credential_hash = hash_token(new_cred)
    row.credential_version = int(row.credential_version) + 1
    row.credential_expires_at = cred_exp
    record_audit_log(
        db,
        actor_user_id=actor.user_id,
        actor_email=actor.user_email,
        action="ENDPOINT_AGENT_CREDENTIAL_ROTATED",
        resource_type="endpoint_agent",
        resource_id=row.agent_id,
        outcome="SUCCESS",
        correlation_id=corr_id,
        details={"credential_version": row.credential_version},
    )
    db.commit()
    return {
        "agent_id": row.agent_id,
        "agent_credential": new_cred,
        "credential_version": row.credential_version,
        "credential_expires_at": cred_exp.isoformat(),
    }


@router.post("/{agent_id}/revoke", status_code=status.HTTP_200_OK)
def revoke_endpoint_agent(
    agent_id: str,
    payload: AgentRevokeRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if not ("super_admin" in principal.roles or "soc_manager" in principal.roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super_admin or soc_manager may revoke endpoint agents.",
        )
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-revoke")
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == agent_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Endpoint agent not found.")
    row.is_revoked = True
    row.revoked_at = now
    row.revoked_reason = sanitize_text(payload.reason, 160)
    row.status = "REVOKED"
    row.credential_hash = None
    if row.endpoint_inventory_id:
        ep = db.execute(
            select(EndpointInventory).where(EndpointInventory.id == row.endpoint_inventory_id)
        ).scalar_one_or_none()
        if ep is not None:
            ep.agent_status = "REVOKED"
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ENDPOINT_AGENT_REVOKED",
        resource_type="endpoint_agent",
        resource_id=row.agent_id,
        outcome="SUCCESS",
        correlation_id=corr_id,
        details={"reason": row.revoked_reason},
    )
    emit_security_event(
        db,
        event_type="ENDPOINT_AGENT_REVOKED",
        category="ENDPOINT",
        severity="HIGH",
        summary=f"Endpoint agent {row.agent_id} revoked ({row.revoked_reason})",
        correlation_id=corr_id,
        actor_user_id=principal.user.id,
        is_synthetic=False,
    )
    db.commit()
    return {"agent_id": row.agent_id, "status": "REVOKED", "is_revoked": True}


@router.post("/register", status_code=status.HTTP_200_OK)
def register_endpoint_agent(
    payload: AgentRegisterRequest,
    request: Request,
    actor: Annotated[IngestActor, Depends(resolve_ingest_actor("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-register")
    clean_agent_id = sanitize_text(payload.agent_id, 80)
    clean_host = sanitize_text(payload.hostname, 128)
    clean_os = sanitize_text(payload.os_family.upper(), 32)

    ep = _upsert_endpoint_inventory(
        db,
        hostname=clean_host,
        os_family=clean_os,
        ip_address=payload.ip_address,
        status_str="ONLINE",
    )

    caps_data = [
        {
            "channel": sanitize_text(c.channel, 120),
            "status": c.status.upper(),
            "detail": sanitize_text(c.detail, 255),
        }
        for c in payload.capabilities
    ]
    modules_json = json.dumps([sanitize_text(m, 48) for m in payload.collect_modules])
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == clean_agent_id)
    ).scalar_one_or_none()
    _assert_agent_access(
        db, row=row, actor=actor, requested_agent_id=clean_agent_id, correlation_id=corr_id
    )
    if row is None:
        row = EndpointAgent(
            agent_id=clean_agent_id,
            hostname=clean_host,
            os_family=clean_os,
            os_version=sanitize_text(payload.os_version, 160),
            arch=sanitize_text(payload.arch, 32),
            agent_version=sanitize_text(payload.agent_version, 48),
            ip_address=sanitize_text(payload.ip_address, 64),
            status="ONLINE",
            capabilities_json=json.dumps(caps_data),
            collect_modules_json=modules_json,
            endpoint_inventory_id=ep.id,
            registered_by_user_id=actor.user_id,
            registered_at=now,
            last_heartbeat_at=now,
        )
        db.add(row)
    else:
        row.hostname = clean_host
        row.os_family = clean_os
        row.os_version = sanitize_text(payload.os_version, 160)
        row.arch = sanitize_text(payload.arch, 32)
        row.agent_version = sanitize_text(payload.agent_version, 48)
        row.ip_address = sanitize_text(payload.ip_address, 64)
        row.status = "ONLINE"
        row.capabilities_json = json.dumps(caps_data)
        row.collect_modules_json = modules_json
        row.endpoint_inventory_id = ep.id
        row.last_heartbeat_at = now

    record_audit_log(
        db,
        actor_user_id=actor.user_id,
        actor_email=actor.user_email,
        action="ENDPOINT_AGENT_REGISTERED",
        resource_type="endpoint_agent",
        resource_id=clean_agent_id,
        outcome="SUCCESS",
        correlation_id=corr_id,
        details={
            "hostname": clean_host,
            "os_family": clean_os,
            "agent_version": payload.agent_version,
        },
    )
    emit_security_event(
        db,
        event_type="ENDPOINT_AGENT_REGISTERED",
        category="ENDPOINT",
        severity="INFO",
        summary=f"Endpoint agent {clean_agent_id} registered on {clean_host} ({clean_os})",
        correlation_id=corr_id,
        actor_user_id=actor.user_id,
        ip_address=sanitize_text(payload.ip_address, 64),
        is_synthetic=False,
    )
    db.commit()
    return {
        "agent_id": row.agent_id,
        "status": "ONLINE",
        "endpoint_inventory_id": ep.id,
        "registered_at": row.registered_at.isoformat(),
    }


@router.post("/heartbeat", status_code=status.HTTP_200_OK)
def ingest_agent_heartbeat(
    payload: AgentHeartbeatRequest,
    request: Request,
    actor: Annotated[IngestActor, Depends(resolve_ingest_actor("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-heartbeat")
    clean_agent_id = sanitize_text(payload.agent_id, 80)
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == clean_agent_id)
    ).scalar_one_or_none()
    _assert_agent_access(
        db, row=row, actor=actor, requested_agent_id=clean_agent_id, correlation_id=corr_id
    )
    if row is None:
        host = sanitize_text(payload.hostname or clean_agent_id, 128)
        os_fam = sanitize_text((payload.os_family or "UNKNOWN").upper(), 32)
        ep = _upsert_endpoint_inventory(
            db, hostname=host, os_family=os_fam, ip_address="127.0.0.1", status_str="ONLINE"
        )
        row = EndpointAgent(
            agent_id=clean_agent_id,
            hostname=host,
            os_family=os_fam,
            status=sanitize_text(payload.status.upper(), 24),
            endpoint_inventory_id=ep.id,
            registered_by_user_id=actor.user_id,
            registered_at=now,
            last_heartbeat_at=now,
        )
        db.add(row)
        db.flush()

    chs_data = [
        {
            "channel": sanitize_text(c.channel, 120),
            "status": c.status.upper(),
            "detail": sanitize_text(c.detail, 255),
        }
        for c in payload.channels
    ]
    row.status = sanitize_text(payload.status.upper(), 24)
    row.uptime_seconds = payload.uptime_seconds
    row.queue_depth = payload.queue_depth
    row.forwarded_total = payload.forwarded_total
    row.dlq_total = payload.dlq_total
    row.last_heartbeat_at = now
    if chs_data:
        row.capabilities_json = json.dumps(chs_data)
    if row.endpoint_inventory_id:
        ep = db.execute(
            select(EndpointInventory).where(EndpointInventory.id == row.endpoint_inventory_id)
        ).scalar_one_or_none()
        if ep is not None:
            ep.last_seen_at = now
            ep.agent_status = row.status

    hb = AgentHeartbeat(
        id=str(uuid.uuid4()),
        agent_id=clean_agent_id,
        status=row.status,
        uptime_seconds=payload.uptime_seconds,
        queue_depth=payload.queue_depth,
        spool_pending=payload.spool_pending,
        forwarded_total=payload.forwarded_total,
        dlq_total=payload.dlq_total,
        goroutines=payload.goroutines,
        heap_alloc_bytes=payload.heap_alloc_bytes,
        cpu_percent_est=payload.cpu_percent_est,
        memory_used_pct=payload.memory_used_pct,
        disk_used_pct=payload.disk_used_pct,
        channels_json=json.dumps(chs_data),
        received_at=now,
    )
    db.add(hb)

    # Cap stored heartbeats per agent cleanly to last 100 entries
    old_cutoff = db.execute(
        select(AgentHeartbeat.received_at)
        .where(AgentHeartbeat.agent_id == clean_agent_id)
        .order_by(AgentHeartbeat.received_at.desc())
        .offset(100)
        .limit(1)
    ).scalar_one_or_none()
    if old_cutoff is not None:
        db.execute(
            delete(AgentHeartbeat).where(
                AgentHeartbeat.agent_id == clean_agent_id,
                AgentHeartbeat.received_at <= old_cutoff,
            )
        )

    db.commit()
    return {"agent_id": clean_agent_id, "status": row.status, "received_at": now.isoformat()}


@router.post("/inventory", status_code=status.HTTP_200_OK)
def ingest_agent_inventory(
    payload: AgentInventoryRequest,
    request: Request,
    actor: Annotated[IngestActor, Depends(resolve_ingest_actor("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-inventory")
    clean_agent_id = sanitize_text(payload.agent_id, 80)
    clean_host = sanitize_text(payload.hostname, 128)
    clean_os = sanitize_text(payload.os_family.upper(), 32)
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == clean_agent_id)
    ).scalar_one_or_none()
    _assert_agent_access(
        db, row=row, actor=actor, requested_agent_id=clean_agent_id, correlation_id=corr_id
    )

    ep = _upsert_endpoint_inventory(
        db,
        hostname=clean_host,
        os_family=clean_os,
        ip_address=payload.ip_address,
        status_str="ONLINE",
    )

    if row is None:
        row = EndpointAgent(
            agent_id=clean_agent_id,
            hostname=clean_host,
            os_family=clean_os,
            os_version=sanitize_text(payload.os_version, 160),
            ip_address=sanitize_text(payload.ip_address, 64),
            endpoint_inventory_id=ep.id,
            registered_by_user_id=actor.user_id,
        )
        db.add(row)
        db.flush()

    row.os_version = sanitize_text(payload.os_version, 160)
    row.ip_address = sanitize_text(payload.ip_address, 64)
    row.endpoint_inventory_id = ep.id
    row.resources_json = json.dumps(payload.resources.model_dump())
    row.security_posture_json = json.dumps(
        redact_sensitive_dict(payload.security_posture.model_dump())
    )
    row.services_json = json.dumps([s.model_dump() for s in payload.services[:150]])
    if payload.channels:
        row.capabilities_json = json.dumps([c.model_dump() for c in payload.channels])
    row.last_inventory_at = now
    row.last_heartbeat_at = now

    # Sync software packages idempotently
    for sw in payload.software:
        pkg_name = sanitize_text(sw.name, 160)
        pkg_ver = sanitize_text(sw.version, 80)
        existing_sw = db.execute(
            select(AssetSoftwarePackage).where(
                AssetSoftwarePackage.agent_id == clean_agent_id,
                AssetSoftwarePackage.package_name == pkg_name,
                AssetSoftwarePackage.version == pkg_ver,
            )
        ).scalar_one_or_none()
        if existing_sw is None:
            db.add(
                AssetSoftwarePackage(
                    agent_id=clean_agent_id,
                    endpoint_id=ep.id,
                    package_name=pkg_name,
                    version=pkg_ver,
                    publisher=sanitize_text(sw.publisher, 128),
                    package_source=sanitize_text(sw.package_source, 32),
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )
        else:
            existing_sw.last_seen_at = now
            existing_sw.endpoint_id = ep.id

    # Replace latest bounded process & network socket snapshots cleanly per agent
    db.execute(delete(AssetProcessSnapshot).where(AssetProcessSnapshot.agent_id == clean_agent_id))
    for pr in payload.processes[:150]:
        db.add(
            AssetProcessSnapshot(
                agent_id=clean_agent_id,
                pid=pr.pid,
                ppid=pr.ppid,
                process_name=sanitize_text(pr.name, 128),
                executable=sanitize_text(pr.executable, 220),
                command_line_redacted=sanitize_text(pr.command_line_redacted, 200),
                username=sanitize_text(pr.username, 80),
                observed_at=now,
            )
        )

    db.execute(delete(AssetNetworkSocket).where(AssetNetworkSocket.agent_id == clean_agent_id))
    for sk in payload.sockets[:150]:
        db.add(
            AssetNetworkSocket(
                agent_id=clean_agent_id,
                protocol=sanitize_text(sk.protocol, 16),
                local_addr=sanitize_text(sk.local_addr, 64),
                local_port=sk.local_port,
                remote_addr=sanitize_text(sk.remote_addr, 64),
                remote_port=sk.remote_port,
                state=sanitize_text(sk.state, 24),
                pid=sk.pid,
                observed_at=now,
            )
        )

    db.commit()
    return {
        "agent_id": clean_agent_id,
        "endpoint_inventory_id": ep.id,
        "software_recorded": len(payload.software),
        "processes_recorded": len(payload.processes[:150]),
        "services_recorded": len(payload.services[:150]),
        "sockets_recorded": len(payload.sockets[:150]),
        "collected_at": now.isoformat(),
    }


@router.get("")
def list_registered_agents(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    rows = (
        db.execute(
            select(EndpointAgent)
            .where(EndpointAgent.org_id == org_id)
            .order_by(EndpointAgent.last_heartbeat_at.desc())
        )
        .scalars()
        .all()
    )
    items = []
    online_count = 0
    stale_count = 0
    offline_count = 0
    for r in rows:
        live_status = compute_honest_agent_status(
            r.last_heartbeat_at, r.status, is_revoked=bool(r.is_revoked)
        )
        if live_status == "ONLINE":
            online_count += 1
        elif live_status == "STALE":
            stale_count += 1
        elif live_status != "REVOKED":
            offline_count += 1
        sw_cnt = int(
            db.execute(
                select(func.count(AssetSoftwarePackage.id)).where(
                    AssetSoftwarePackage.agent_id == r.agent_id
                )
            ).scalar_one()
        )
        items.append(
            {
                "agent_id": r.agent_id,
                "hostname": r.hostname,
                "os_family": r.os_family,
                "os_version": r.os_version,
                "arch": r.arch,
                "agent_version": r.agent_version,
                "ip_address": r.ip_address,
                "status": live_status,
                "is_revoked": bool(r.is_revoked),
                "credential_version": int(r.credential_version),
                "credential_expires_at": (
                    r.credential_expires_at.isoformat() if r.credential_expires_at else None
                ),
                "uptime_seconds": r.uptime_seconds,
                "queue_depth": r.queue_depth,
                "forwarded_total": r.forwarded_total,
                "dlq_total": r.dlq_total,
                "capabilities": json.loads(r.capabilities_json or "[]"),
                "security_posture": json.loads(r.security_posture_json or "{}"),
                "resources": json.loads(r.resources_json or "{}"),
                "software_count": sw_cnt,
                "last_heartbeat_at": r.last_heartbeat_at.isoformat(),
                "last_inventory_at": (
                    r.last_inventory_at.isoformat() if r.last_inventory_at else None
                ),
            }
        )
    return {
        "summary": {
            "total": len(items),
            "online": online_count,
            "stale": stale_count,
            "offline": offline_count,
        },
        "agents": items,
    }


@router.get("/{agent_id}")
def get_agent_detail(
    agent_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == agent_id)
    ).scalar_one_or_none()
    if row is None or row.org_id != org_id:
        raise HTTPException(status_code=404, detail="Endpoint agent not found.")
    hbs = (
        db.execute(
            select(AgentHeartbeat)
            .where(AgentHeartbeat.agent_id == agent_id)
            .order_by(AgentHeartbeat.received_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    sw = (
        db.execute(
            select(AssetSoftwarePackage)
            .where(AssetSoftwarePackage.agent_id == agent_id)
            .order_by(AssetSoftwarePackage.package_name.asc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    procs = (
        db.execute(
            select(AssetProcessSnapshot)
            .where(AssetProcessSnapshot.agent_id == agent_id)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    sockets = (
        db.execute(
            select(AssetNetworkSocket)
            .where(AssetNetworkSocket.agent_id == agent_id)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {
        "agent": {
            "agent_id": row.agent_id,
            "hostname": row.hostname,
            "os_family": row.os_family,
            "os_version": row.os_version,
            "arch": row.arch,
            "agent_version": row.agent_version,
            "ip_address": row.ip_address,
            "status": compute_honest_agent_status(
                row.last_heartbeat_at, row.status, is_revoked=bool(row.is_revoked)
            ),
            "is_revoked": bool(row.is_revoked),
            "credential_version": int(row.credential_version),
            "credential_expires_at": (
                row.credential_expires_at.isoformat() if row.credential_expires_at else None
            ),
            "uptime_seconds": row.uptime_seconds,
            "queue_depth": row.queue_depth,
            "forwarded_total": row.forwarded_total,
            "dlq_total": row.dlq_total,
            "capabilities": json.loads(row.capabilities_json or "[]"),
            "collect_modules": json.loads(row.collect_modules_json or "[]"),
            "security_posture": json.loads(row.security_posture_json or "{}"),
            "resources": json.loads(row.resources_json or "{}"),
            "services": json.loads(row.services_json or "[]")[:limit],
            "last_heartbeat_at": row.last_heartbeat_at.isoformat(),
            "last_inventory_at": (
                row.last_inventory_at.isoformat() if row.last_inventory_at else None
            ),
        },
        "heartbeats": [
            {
                "status": h.status,
                "uptime_seconds": h.uptime_seconds,
                "queue_depth": h.queue_depth,
                "forwarded_total": h.forwarded_total,
                "dlq_total": h.dlq_total,
                "goroutines": h.goroutines,
                "heap_alloc_bytes": h.heap_alloc_bytes,
                "received_at": h.received_at.isoformat(),
            }
            for h in hbs
        ],
        "software": [
            {
                "package_name": s.package_name,
                "version": s.version,
                "publisher": s.publisher,
                "package_source": s.package_source,
            }
            for s in sw
        ],
        "processes": [
            {
                "pid": p.pid,
                "ppid": p.ppid,
                "process_name": p.process_name,
                "executable": p.executable,
                "command_line_redacted": p.command_line_redacted,
            }
            for p in procs
        ],
        "sockets": [
            {
                "protocol": sk.protocol,
                "local_addr": sk.local_addr,
                "local_port": sk.local_port,
                "remote_addr": sk.remote_addr,
                "remote_port": sk.remote_port,
                "state": sk.state,
                "pid": sk.pid,
            }
            for sk in sockets
        ],
    }
