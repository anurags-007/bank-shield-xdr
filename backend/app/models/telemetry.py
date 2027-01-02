"""Structured ECS/OCSF-inspired SIEM security event model (v1.0 & v2.0 compatible)."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_type_occurred", "event_type", "occurred_at"),
        Index("ix_security_events_sev_occurred", "severity", "occurred_at"),
        Index("ix_security_events_account_occurred", "bank_account_id", "occurred_at"),
        Index("ix_security_events_dedup_hash", "dedup_hash"),
        Index("ix_security_events_source_type", "source_type"),
        Index("ix_security_events_src_occurred", "source_type", "occurred_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    schema_version: Mapped[str] = mapped_column(String(16), default="2.0", nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    customer_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    bank_account_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    transaction_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    device_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="127.0.0.1", nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    synthetic_label: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )

    # Phase 3 ECS/OCSF-inspired SIEM normalization fields (nullable/defaulted for v1.0 compat)
    source_type: Mapped[str] = mapped_column(String(48), default="banking_app", nullable=False)
    source_name: Mapped[str] = mapped_column(String(100), default="bankshield-core", nullable=False)
    event_action: Mapped[str | None] = mapped_column(String(80), nullable=True)
    event_outcome: Mapped[str] = mapped_column(String(24), default="UNKNOWN", nullable=False)
    ingestion_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    employee_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(120), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dedup_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_event_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ocsf_class_uid: Mapped[int | None] = mapped_column(nullable=True, index=True)
    ocsf_category_uid: Mapped[int | None] = mapped_column(nullable=True)
    ocsf_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    ocsf_json: Mapped[str | None] = mapped_column(Text, nullable=True)
