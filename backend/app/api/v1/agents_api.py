"""Live Endpoint Agent Registration, Heartbeat Monitoring & Asset Inventory APIs."""

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.database import get_db
from app.core.events import emit_security_event
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now
from app.models.endpoint_telemetry import (
    AgentHeartbeat,
    AssetNetworkSocket,
    AssetProcessSnapshot,
    AssetSoftwarePackage,
    EndpointAgent,
)
from app.models.security_analytics import EndpointInventory
from app.siem.normalizer import redact_sensitive_dict, sanitize_text

router = APIRouter(prefix="/agents", tags=["Endpoint Agents & Host Inventory"])

_SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")


def _validate_agent_id_value(v: str) -> str:
    s = v.strip()
    if not _SAFE_AGENT_ID_RE.fullmatch(s):
        raise ValueError("agent_id must match ^[A-Za-z0-9._-]{3,80}$")
    return s


def _assert_agent_ownership(
    db: Session,
    *,
    row: EndpointAgent,
    principal: AuthenticatedPrincipal,
    correlation_id: str,
) -> None:
    """Prevent one low-privileged ingestion identity from hijacking another owner's agent_id."""
    if row.registered_by_user_id is None:
        row.registered_by_user_id = principal.user.id
        return
    if row.registered_by_user_id == principal.user.id or "super_admin" in principal.roles:
        return
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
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


def compute_honest_agent_status(last_hb: datetime | None, recorded_status: str) -> str:
    """Compute true runtime health status based on heartbeat freshness without faking ONLINE."""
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


@router.post("/register", status_code=status.HTTP_200_OK)
def register_endpoint_agent(
    payload: AgentRegisterRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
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
            registered_by_user_id=principal.user.id,
            registered_at=now,
            last_heartbeat_at=now,
        )
        db.add(row)
    else:
        _assert_agent_ownership(
            db, row=row, principal=principal, correlation_id=corr_id
        )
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
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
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
        actor_user_id=principal.user.id,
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
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    corr_id = getattr(request.state, "correlation_id", "agent-heartbeat")
    clean_agent_id = sanitize_text(payload.agent_id, 80)
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == clean_agent_id)
    ).scalar_one_or_none()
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
            registered_by_user_id=principal.user.id,
            registered_at=now,
            last_heartbeat_at=now,
        )
        db.add(row)
        db.flush()
    else:
        _assert_agent_ownership(db, row=row, principal=principal, correlation_id=corr_id)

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
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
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
    if row is not None:
        _assert_agent_ownership(db, row=row, principal=principal, correlation_id=corr_id)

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
            registered_by_user_id=principal.user.id,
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
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = (
        db.execute(select(EndpointAgent).order_by(EndpointAgent.last_heartbeat_at.desc()))
        .scalars()
        .all()
    )
    items = []
    online_count = 0
    stale_count = 0
    offline_count = 0
    for r in rows:
        live_status = compute_honest_agent_status(r.last_heartbeat_at, r.status)
        if live_status == "ONLINE":
            online_count += 1
        elif live_status == "STALE":
            stale_count += 1
        else:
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
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> dict[str, Any]:
    row = db.execute(
        select(EndpointAgent).where(EndpointAgent.agent_id == agent_id)
    ).scalar_one_or_none()
    if row is None:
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
            "status": compute_honest_agent_status(row.last_heartbeat_at, row.status),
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
