"""Phase 4 File Integrity Monitoring (FIM) Models: Policies, Baselines, Events & Approvals."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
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


class FimPolicy(Base):
    __tablename__ = "fim_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    os_target: Mapped[str] = mapped_column(String(24), default="ALL", nullable=False)
    watch_paths_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    exclusions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    debounce_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    require_baseline_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FimBaselineEntry(Base):
    __tablename__ = "fim_baseline_entries"
    __table_args__ = (
        UniqueConstraint("policy_id", "hostname", "file_path", name="uq_fim_policy_host_path"),
        Index("ix_fim_baseline_host", "hostname"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("fim_policies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False)
    file_path: Mapped[str] = mapped_column(String(400), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    file_mode: Mapped[str] = mapped_column(String(32), default="0600", nullable=False)
    owner_identity: Mapped[str] = mapped_column(String(80), default="system", nullable=False)
    approval_status: Mapped[str] = mapped_column(
        String(24), default="PENDING_APPROVAL", nullable=False
    )
    baseline_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class FimChangeEvent(Base):
    __tablename__ = "fim_change_events"
    __table_args__ = (
        Index("ix_fim_change_dedup", "dedup_key", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("fim_policies.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(400), nullable=False)
    change_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    prev_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    new_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prev_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    new_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    prev_owner: Mapped[str | None] = mapped_column(String(80), nullable=True)
    new_owner: Mapped[str | None] = mapped_column(String(80), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False, index=True)
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
