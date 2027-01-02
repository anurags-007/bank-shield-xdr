"""Phase 5 Asset Criticality, Advisory Catalog & Vulnerability Finding Lifecycle Models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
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


class AssetProfile(Base):
    __tablename__ = "asset_profiles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    os_family: Mapped[str] = mapped_column(String(32), default="UNKNOWN", nullable=False)
    os_version: Mapped[str] = mapped_column(String(160), default="UNKNOWN", nullable=False)
    asset_criticality: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False)
    exposure_tier: Mapped[str] = mapped_column(String(24), default="INTERNAL", nullable=False)
    business_unit: Mapped[str] = mapped_column(String(80), default="CORE_BANKING", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="SOC_PLATFORM_TEAM", nullable=False)
    sbom_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sbom_components_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class VulnerabilityAdvisory(Base):
    __tablename__ = "vulnerability_advisories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    cwe_id: Mapped[str] = mapped_column(String(32), default="CWE-UNKNOWN", nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(24), default="ANY", nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    vendor_name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    affected_version_gte: Mapped[str | None] = mapped_column(String(64), nullable=True)
    affected_version_lt: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    cvss_vector: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    epss_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_date_added: Mapped[str | None] = mapped_column(String(24), nullable=True)
    source_feed: Mapped[str] = mapped_column(String(48), default="CISA_KEV", nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    patch_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class AssetVulnerabilityFinding(Base):
    __tablename__ = "asset_vulnerability_findings"
    __table_args__ = (
        UniqueConstraint(
            "hostname", "cve_id", "package_name", "installed_version",
            name="uq_asset_vuln_finding_pkg_ver",
        ),
        Index("ix_asset_vuln_status", "lifecycle_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    advisory_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("vulnerability_advisories.id", ondelete="CASCADE"),
        nullable=False,
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(160), nullable=False)
    installed_version: Mapped[str] = mapped_column(String(80), nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asset_criticality: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    remediation_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status_updated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )
