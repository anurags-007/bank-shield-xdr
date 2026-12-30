"""Authentication, MFA, session management, and refresh token rotation router."""

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.schemas import (
    LoginRequest,
    MfaSetupRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    RefreshRequest,
    SessionSummary,
    TokenResponse,
    UserSummary,
)
from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.events import emit_security_event
from app.core.kms import KmsAccessDeniedError, ProviderOutageError
from app.core.mfa_crypto import decrypt_mfa_secret, encrypt_mfa_secret
from app.core.rbac import (
    AuthenticatedPrincipal,
    get_current_principal,
    get_user_roles_and_permissions,
)
from app.core.security import (
    build_totp_uri,
    create_access_token,
    generate_refresh_token,
    generate_totp_secret,
    hash_token,
    utc_now,
    verify_and_consume_totp_step,
    verify_password,
    verify_totp_code,
)
from app.models.iam import LoginEvent, User, UserSession

router = APIRouter(prefix="/auth", tags=["Authentication & MFA"])


def _client_meta(request: Request) -> tuple[str, str, str]:
    ip_addr = request.client.host if request.client else "127.0.0.1"
    user_agent = (request.headers.get("user-agent") or "unknown")[:250]
    corr_id = getattr(request.state, "correlation_id", "unknown")
    return ip_addr, user_agent, corr_id


def _decrypt_user_mfa_or_fail(
    db: Session,
    *,
    user: User,
    correlation_id: str,
) -> str:
    try:
        return decrypt_mfa_secret(
            db,
            user_id=user.id,
            stored_value=user.mfa_secret,
            actor_user_id=user.id,
            actor_email=user.email,
            correlation_id=correlation_id,
        )
    except ProviderOutageError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Key management provider unavailable; MFA verification failed closed.",
        ) from exc
    except KmsAccessDeniedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA secret could not be verified.",
        ) from exc


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    settings = get_settings()
    ip_addr, user_agent, corr_id = _client_meta(request)
    email_norm = payload.email.strip().lower()
    now = utc_now()

    user = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    if user is None:
        db.add(
            LoginEvent(
                user_id=None,
                email_attempted=email_norm,
                success=False,
                failure_reason="UNKNOWN_ACCOUNT",
                mfa_used=False,
                ip_address=ip_addr,
                user_agent=user_agent,
                correlation_id=corr_id,
            )
        )
        record_audit_log(
            db,
            actor_user_id=None,
            actor_email=email_norm,
            action="AUTH_LOGIN_FAILED",
            resource_type="auth",
            outcome="FAILURE",
            ip_address=ip_addr,
            correlation_id=corr_id,
            details={"reason": "UNKNOWN_ACCOUNT"},
        )
        emit_security_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            category="AUTH",
            severity="LOW",
            summary=f"Failed login for unknown account {email_norm}",
            correlation_id=corr_id,
            ip_address=ip_addr,
            metadata={"email": email_norm, "reason": "UNKNOWN_ACCOUNT"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    # Check active / lockout status
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    if user.is_locked:
        if user.locked_until and user.locked_until.replace(tzinfo=now.tzinfo) <= now:
            user.is_locked = False
            user.failed_login_attempts = 0
            user.locked_until = None
        else:
            db.add(
                LoginEvent(
                    user_id=user.id,
                    email_attempted=email_norm,
                    success=False,
                    failure_reason="ACCOUNT_LOCKED",
                    mfa_used=False,
                    ip_address=ip_addr,
                    user_agent=user_agent,
                    correlation_id=corr_id,
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is temporarily locked due to repeated failed attempts.",
            )

    # Verify Argon2id password
    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        reason = "INVALID_PASSWORD"
        if user.failed_login_attempts >= settings.max_login_attempts:
            user.is_locked = True
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            reason = "LOCKOUT_TRIGGERED"

        db.add(
            LoginEvent(
                user_id=user.id,
                email_attempted=email_norm,
                success=False,
                failure_reason=reason,
                mfa_used=False,
                ip_address=ip_addr,
                user_agent=user_agent,
                correlation_id=corr_id,
            )
        )
        record_audit_log(
            db,
            actor_user_id=user.id,
            actor_email=user.email,
            action="AUTH_LOGIN_FAILED",
            resource_type="user",
            resource_id=user.id,
            outcome="FAILURE",
            ip_address=ip_addr,
            correlation_id=corr_id,
            details={"reason": reason, "failed_attempts": user.failed_login_attempts},
        )
        emit_security_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            category="AUTH",
            severity="HIGH" if reason == "LOCKOUT_TRIGGERED" else "MEDIUM",
            summary=f"Authentication failure ({reason}) for {user.email}",
            correlation_id=corr_id,
            actor_user_id=user.id,
            ip_address=ip_addr,
            metadata={"reason": reason, "failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    # Verify TOTP MFA if enrolled
    mfa_verified = False
    if user.mfa_enabled:
        if not payload.totp_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA_REQUIRED",
                headers={"X-MFA-Required": "true"},
            )
        decrypted_secret = (
            _decrypt_user_mfa_or_fail(db, user=user, correlation_id=corr_id)
            if user.mfa_secret
            else ""
        )
        if not decrypted_secret or not verify_and_consume_totp_step(
            db,
            user_id=user.id,
            secret=decrypted_secret,
            code=payload.totp_code,
            purpose="AUTH_LOGIN",
        ):
            user.failed_login_attempts += 1
            t_reason = "INVALID_TOTP"
            if user.failed_login_attempts >= settings.max_login_attempts:
                user.is_locked = True
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                t_reason = "LOCKOUT_TRIGGERED_TOTP"

            db.add(
                LoginEvent(
                    user_id=user.id,
                    email_attempted=email_norm,
                    success=False,
                    failure_reason=t_reason,
                    mfa_used=True,
                    ip_address=ip_addr,
                    user_agent=user_agent,
                    correlation_id=corr_id,
                )
            )
            record_audit_log(
                db,
                actor_user_id=user.id,
                actor_email=user.email,
                action="AUTH_MFA_FAILED",
                resource_type="user",
                resource_id=user.id,
                outcome="FAILURE",
                ip_address=ip_addr,
                correlation_id=corr_id,
                details={"reason": t_reason, "failed_attempts": user.failed_login_attempts},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or replayed MFA verification code.",
            )
        mfa_verified = True

    user.failed_login_attempts = 0
    user.locked_until = None

    raw_refresh = generate_refresh_token()
    family_id = str(uuid.uuid4())
    session_row = UserSession(
        user_id=user.id,
        refresh_token_hash=hash_token(raw_refresh),
        token_family_id=family_id,
        ip_address=ip_addr,
        user_agent=user_agent,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        created_at=now,
        last_seen_at=now,
    )
    db.add(session_row)
    db.flush()

    roles, perms = get_user_roles_and_permissions(db, user.id)
    access_token = create_access_token(
        subject=user.id,
        email=user.email,
        session_id=session_row.id,
        roles=roles,
        permissions=sorted(perms),
        mfa_verified=mfa_verified,
    )

    db.add(
        LoginEvent(
            user_id=user.id,
            email_attempted=email_norm,
            success=True,
            failure_reason=None,
            mfa_used=mfa_verified,
            ip_address=ip_addr,
            user_agent=user_agent,
            correlation_id=corr_id,
        )
    )
    record_audit_log(
        db,
        actor_user_id=user.id,
        actor_email=user.email,
        action="AUTH_LOGIN_SUCCESS",
        resource_type="session",
        resource_id=session_row.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"mfa_verified": mfa_verified, "roles": roles},
    )
    emit_security_event(
        db,
        event_type="AUTH_LOGIN_SUCCESS",
        category="AUTH",
        severity="INFO",
        summary=f"Successful login for {user.email} (MFA={mfa_verified})",
        correlation_id=corr_id,
        actor_user_id=user.id,
        ip_address=ip_addr,
        metadata={"mfa_verified": mfa_verified, "roles": roles},
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        session_id=session_row.id,
        mfa_verified=mfa_verified,
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    settings = get_settings()
    ip_addr, user_agent, corr_id = _client_meta(request)
    now = utc_now()
    token_digest = hash_token(payload.refresh_token)

    existing = db.execute(
        select(UserSession).where(UserSession.refresh_token_hash == token_digest)
    ).scalar_one_or_none()

    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    # Refresh token reuse detection -> revoke entire token family!
    if existing.is_revoked:
        db.execute(
            update(UserSession)
            .where(UserSession.token_family_id == existing.token_family_id)
            .values(is_revoked=True, revoked_reason="REFRESH_TOKEN_REUSE_DETECTED")
        )
        record_audit_log(
            db,
            actor_user_id=existing.user_id,
            actor_email="security-monitor",
            action="AUTH_REFRESH_REUSE_DETECTED",
            resource_type="session_family",
            resource_id=existing.token_family_id,
            outcome="BLOCKED",
            ip_address=ip_addr,
            correlation_id=corr_id,
            details={"reused_session_id": existing.id},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected; session family revoked.",
        )

    if existing.expires_at.replace(tzinfo=now.tzinfo) <= now:
        existing.is_revoked = True
        existing.revoked_reason = "EXPIRED"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired.",
        )

    created_utc = (
        existing.created_at
        if existing.created_at.tzinfo is not None
        else existing.created_at.replace(tzinfo=now.tzinfo)
    )
    if (now - created_utc).total_seconds() > 28800:
        existing.is_revoked = True
        existing.revoked_reason = "ZERO_TRUST_8H_MAX_LIFETIME"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session lifetime exceeded 8-hour Zero Trust window.",
        )

    user = db.get(User, existing.user_id)
    if user is None or not user.is_active or user.is_locked:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account unavailable.")

    # Atomic single-use token rotation prevents concurrent refresh race splitting
    rot_res = db.execute(
        update(UserSession)
        .where(UserSession.id == existing.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_reason="ROTATED")
    )
    if rot_res.rowcount != 1:
        db.execute(
            update(UserSession)
            .where(UserSession.token_family_id == existing.token_family_id)
            .values(is_revoked=True, revoked_reason="REFRESH_TOKEN_REUSE_DETECTED")
        )
        record_audit_log(
            db,
            actor_user_id=existing.user_id,
            actor_email="security-monitor",
            action="AUTH_REFRESH_RACE_OR_REUSE_DETECTED",
            resource_type="session_family",
            resource_id=existing.token_family_id,
            outcome="BLOCKED",
            ip_address=ip_addr,
            correlation_id=corr_id,
            details={"reused_session_id": existing.id},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse or concurrent race detected; session family revoked.",
        )

    new_refresh = generate_refresh_token()
    new_session = UserSession(
        user_id=user.id,
        refresh_token_hash=hash_token(new_refresh),
        token_family_id=existing.token_family_id,
        ip_address=ip_addr,
        user_agent=user_agent,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        created_at=created_utc,
        last_seen_at=now,
    )
    db.add(new_session)
    db.flush()

    roles, perms = get_user_roles_and_permissions(db, user.id)
    access_token = create_access_token(
        subject=user.id,
        email=user.email,
        session_id=new_session.id,
        roles=roles,
        permissions=sorted(perms),
        mfa_verified=user.mfa_enabled,
    )
    db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        session_id=new_session.id,
        mfa_verified=user.mfa_enabled,
    )


@router.post("/logout")
def logout(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    ip_addr, _, corr_id = _client_meta(request)
    session_row = db.get(UserSession, principal.session_id)
    if session_row:
        session_row.is_revoked = True
        session_row.revoked_reason = "USER_LOGOUT"
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AUTH_LOGOUT",
        resource_type="session",
        resource_id=principal.session_id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me", response_model=UserSummary)
def get_me(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
) -> UserSummary:
    u = principal.user
    return UserSummary(
        id=u.id,
        email=u.email,
        full_name=u.full_name,
        is_active=u.is_active,
        is_locked=u.is_locked,
        mfa_enabled=u.mfa_enabled,
        is_synthetic=u.is_synthetic,
        roles=principal.roles,
        permissions=sorted(principal.permissions),
        created_at=u.created_at,
    )


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: Annotated[Session, Depends(get_db)],
    payload: MfaSetupRequest | None = None,
) -> MfaSetupResponse:
    settings = get_settings()
    ip_addr, _, corr_id = _client_meta(request)

    if principal.user.mfa_enabled:
        decrypted_current = (
            _decrypt_user_mfa_or_fail(db, user=principal.user, correlation_id=corr_id)
            if principal.user.mfa_secret
            else ""
        )
        if (
            payload is None
            or not payload.current_password
            or not verify_password(payload.current_password, principal.user.password_hash)
            or not payload.current_totp_code
            or not decrypted_current
            or not verify_and_consume_totp_step(
                db,
                user_id=principal.user.id,
                secret=decrypted_current,
                code=payload.current_totp_code,
                purpose="MFA_RESET",
            )
        ):
            record_audit_log(
                db,
                actor_user_id=principal.user.id,
                actor_email=principal.user.email,
                action="AUTH_MFA_RESET_BLOCKED",
                resource_type="user",
                resource_id=principal.user.id,
                outcome="BLOCKED",
                ip_address=ip_addr,
                correlation_id=corr_id,
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Step-up verification (current_password and current_totp_code) is required "
                    "before resetting an active MFA configuration."
                ),
            )

    secret = generate_totp_secret()
    was_reset = bool(principal.user.mfa_enabled)
    principal.user.mfa_secret = encrypt_mfa_secret(
        db,
        user_id=principal.user.id,
        plaintext_secret=secret,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        correlation_id=corr_id,
    )
    principal.user.mfa_enabled = False
    if was_reset:
        # Revoke all other sessions on MFA re-enrollment reset
        db.execute(
            update(UserSession)
            .where(
                UserSession.user_id == principal.user.id,
                UserSession.id != principal.session_id,
                UserSession.is_revoked.is_(False),
            )
            .values(is_revoked=True, revoked_reason="MFA_RESET_REVOCATION")
        )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AUTH_MFA_SETUP_INITIATED",
        resource_type="user",
        resource_id=principal.user.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return MfaSetupResponse(
        secret=secret,
        provisioning_uri=build_totp_uri(principal.user.email, secret),
        issuer=settings.mfa_issuer_name,
    )


@router.post("/mfa/verify")
def verify_and_enable_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, bool]:
    ip_addr, _, corr_id = _client_meta(request)
    if principal.user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled on this account.")
    if not principal.user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup has not been initiated.")
    decrypted_secret = _decrypt_user_mfa_or_fail(db, user=principal.user, correlation_id=corr_id)
    if not verify_totp_code(decrypted_secret, payload.totp_code):
        raise HTTPException(status_code=400, detail="Invalid TOTP verification code.")

    principal.user.mfa_enabled = True
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AUTH_MFA_ENABLED",
        resource_type="user",
        resource_id=principal.user.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return {"mfa_enabled": True}


@router.get("/sessions", response_model=list[SessionSummary])
def list_my_sessions(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: Annotated[Session, Depends(get_db)],
) -> list[SessionSummary]:
    rows = (
        db.execute(
            select(UserSession)
            .where(UserSession.user_id == principal.user.id)
            .order_by(UserSession.created_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    return [
        SessionSummary(
            id=r.id,
            ip_address=r.ip_address,
            user_agent=r.user_agent,
            is_revoked=r.is_revoked,
            revoked_reason=r.revoked_reason,
            expires_at=r.expires_at,
            created_at=r.created_at,
            last_seen_at=r.last_seen_at,
        )
        for r in rows
    ]


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    ip_addr, _, corr_id = _client_meta(request)
    row = db.get(UserSession, session_id)
    if row is None or row.user_id != principal.user.id:
        raise HTTPException(status_code=404, detail="Session not found.")
    row.is_revoked = True
    row.revoked_reason = "REVOKED_BY_USER"
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AUTH_SESSION_REVOKED",
        resource_type="session",
        resource_id=row.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return {"status": "revoked", "session_id": row.id}
