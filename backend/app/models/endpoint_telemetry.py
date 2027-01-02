"""Live Endpoint Agent Registration, Heartbeat, and Read-Only Asset Inventory Models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    agent_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    os_version: Mapped[str] = mapped_column(String(160), default="UNKNOWN", nullable=False)
    arch: Mapped[str] = mapped_column(String(32), default="amd64", nullable=False)
    agent_version: Mapped[str] = mapped_column(String(48), default="2.1.0-go", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="127.0.0.1", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ONLINE", nullable=False, index=True)
    capabilities_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    collect_modules_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    security_posture_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    resources_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    services_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    uptime_seconds: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    forwarded_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    dlq_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    endpoint_inventory_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("endpoint_inventory.id", ondelete="SET NULL"), nullable=True
    )
    registered_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    credential_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    credential_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    credential_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(160), nullable=True)
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_heartbeat_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    last_inventory_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class AgentHeartbeat(Base):
    __tablename__ = "agent_heartbeats"
    __table_args__ = (
        Index("ix_agent_heartbeats_agent_ts", "agent_id", "received_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="ONLINE", nullable=False)
    uptime_seconds: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    spool_pending: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    forwarded_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    dlq_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    goroutines: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    heap_alloc_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    cpu_percent_est: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    memory_used_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    disk_used_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    channels_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class AssetSoftwarePackage(Base):
    __tablename__ = "asset_software_packages"
    __table_args__ = (
        UniqueConstraint("agent_id", "package_name", "version", name="uq_agent_pkg_ver"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    endpoint_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("endpoint_inventory.id", ondelete="CASCADE"), nullable=True
    )
    package_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(80), nullable=False)
    publisher: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    package_source: Mapped[str] = mapped_column(String(32), default="os_package", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class AssetProcessSnapshot(Base):
    __tablename__ = "asset_process_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    pid: Mapped[int] = mapped_column(Integer, nullable=False)
    ppid: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    process_name: Mapped[str] = mapped_column(String(128), nullable=False)
    executable: Mapped[str] = mapped_column(String(220), default="", nullable=False)
    command_line_redacted: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    username: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class AssetNetworkSocket(Base):
    __tablename__ = "asset_network_sockets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    agent_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    local_addr: Mapped[str] = mapped_column(String(64), nullable=False)
    local_port: Mapped[int] = mapped_column(Integer, nullable=False)
    remote_addr: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    remote_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    state: Mapped[str] = mapped_column(String(24), default="", nullable=False)
    pid: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class AgentEnrollmentToken(Base):
    __tablename__ = "agent_enrollment_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    agent_id_hint: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_by_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_agent_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
