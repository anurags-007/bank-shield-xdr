"""Distributed v2.2 Models: Saved Investigations, OpenSearch Index Outbox, Worker Heartbeats."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SavedInvestigation(Base):
    __tablename__ = "saved_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    query_params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    findings_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class SearchIndexOutbox(Base):
    __tablename__ = "search_index_outbox"
    __table_args__ = (Index("ix_search_outbox_org_status", "org_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    index_name: Mapped[str] = mapped_column(String(160), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False, index=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class DistributedWorkerHeartbeat(Base):
    __tablename__ = "distributed_worker_heartbeats"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    worker_id: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)
    worker_type: Mapped[str] = mapped_column(
        String(32), default="RUST_WORKER", nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(24), default="LIVE", nullable=False)
    rule_cache_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    events_processed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts_emitted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dedup_suppressed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    watermark_epoch_s: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    last_heartbeat_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
