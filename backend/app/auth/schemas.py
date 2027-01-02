"""Strict Pydantic schemas for Phase 1 IAM, RBAC, and Governance APIs."""

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class StrictSchema(BaseModel):
    """Base request schema forbidding unknown fields (anti-mass-assignment)."""

    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictSchema):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)
    recovery_code: str | None = Field(default=None, min_length=12, max_length=32)


class RefreshRequest(StrictSchema):
    refresh_token: str = Field(min_length=20, max_length=256)


class MfaSetupRequest(StrictSchema):
    current_password: str | None = Field(default=None, min_length=8, max_length=128)
    current_totp_code: str | None = Field(default=None, min_length=6, max_length=8)


class MfaVerifyRequest(StrictSchema):
    totp_code: str = Field(min_length=6, max_length=8)


class ChangePasswordRequest(StrictSchema):
    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)


class AdminResetPasswordRequest(StrictSchema):
    new_password: str = Field(min_length=12, max_length=128)
    require_rotation: bool = True


class BootstrapStatusResponse(BaseModel):
    requires_setup: bool
    setup_completed: bool
    operating_mode: str
    simulation_mode: bool
    user_count: int
    local_setup_only: bool
    setup_token_ready: bool
    setup_token_path_hint: str
    legacy_seeded_users_detected: bool


class BootstrapStartRequest(StrictSchema):
    setup_token: str = Field(min_length=16, max_length=256)


class BootstrapStartResponse(BaseModel):
    bootstrap_challenge: str
    totp_secret: str
    provisioning_uri: str
    issuer: str


class BootstrapCompleteRequest(StrictSchema):
    setup_token: str = Field(min_length=16, max_length=256)
    bootstrap_challenge: str = Field(min_length=20, max_length=4096)
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=12, max_length=128)
    totp_code: str = Field(min_length=6, max_length=8)


class BootstrapCompleteResponse(BaseModel):
    initialized: bool
    admin_user_id: str
    email: str
    mfa_enabled: bool
    recovery_codes: list[str]
    setup_disabled_permanently: bool


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    session_id: str
    mfa_verified: bool
    must_rotate_password: bool = False
    mfa_enrollment_required: bool = False


class MfaSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str
    issuer: str


class UserSummary(BaseModel):
    id: str
    org_id: str = "default-org"
    email: str
    full_name: str
    is_active: bool
    is_locked: bool
    mfa_enabled: bool
    is_synthetic: bool
    must_rotate_password: bool = False
    is_bootstrap_admin: bool = False
    roles: list[str]
    permissions: list[str]
    created_at: datetime


class CreateUserRequest(StrictSchema):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=12, max_length=128)
    role_names: list[str] = Field(min_length=1, max_length=5)
    org_id: str | None = Field(default=None, max_length=64)
    is_synthetic: bool = False
    require_password_rotation: bool = False

    @field_validator("email")
    @classmethod
    def validate_email_syntax(cls, v: str) -> str:
        norm = v.strip().lower()
        if not _EMAIL_RE.match(norm):
            raise ValueError("Invalid email address format.")
        return norm

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        from app.core.security import validate_strong_password

        validate_strong_password(v)
        return v


class AssignRolesRequest(StrictSchema):
    role_names: list[str] = Field(min_length=1, max_length=5)


class SessionSummary(BaseModel):
    id: str
    ip_address: str
    user_agent: str
    is_revoked: bool
    revoked_reason: str | None
    expires_at: datetime
    created_at: datetime
    last_seen_at: datetime


class RoleSummary(BaseModel):
    id: str
    name: str
    display_name: str
    description: str
    is_system_role: bool
    permissions: list[str]


class PermissionSummary(BaseModel):
    code: str
    resource: str
    action: str
    description: str


class AuditLogEntryOut(BaseModel):
    id: str
    sequence_no: int
    actor_email: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    ip_address: str
    correlation_id: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_checked: int
    broken_at_sequence: int | None
    reason: str
    verified_at: datetime
