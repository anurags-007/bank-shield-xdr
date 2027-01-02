"""Users management API with RBAC enforcement and separation of duties."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.auth.schemas import (
    AdminResetPasswordRequest,
    AssignRolesRequest,
    CreateUserRequest,
    UserSummary,
)
from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import (
    AuthenticatedPrincipal,
    get_user_roles_and_permissions,
    invalidate_rbac_cache,
    require_permissions,
)
from app.core.security import hash_password, utc_now, validate_strong_password
from app.core.tenant import resolve_effective_org_id
from app.models.iam import Role, User, UserRole, UserSession

router = APIRouter(prefix="/users", tags=["Users & Identity"])


def _to_summary(db: Session, user: User) -> UserSummary:
    roles, perms = get_user_roles_and_permissions(db, user.id)
    return UserSummary(
        id=user.id,
        org_id=getattr(user, "org_id", "default-org") or "default-org",
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        is_locked=user.is_locked,
        mfa_enabled=user.mfa_enabled,
        is_synthetic=user.is_synthetic,
        must_rotate_password=bool(user.must_rotate_password),
        is_bootstrap_admin=bool(user.is_bootstrap_admin),
        roles=roles,
        permissions=sorted(perms),
        created_at=user.created_at,
    )


@router.get("")
def list_users(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    total = db.execute(select(func.count(User.id)).where(User.org_id == org_id)).scalar_one()
    users = (
        db.execute(
            select(User)
            .where(User.org_id == org_id)
            .order_by(User.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [_to_summary(db, u) for u in users],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("", response_model=UserSummary, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    email_norm = payload.email.strip().lower()
    if db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered.")

    # Enforce Maker/Checker role separation even at assignment time
    if "banking_maker" in payload.role_names and "banking_checker" in payload.role_names:
        raise HTTPException(
            status_code=400,
            detail=(
                "Separation of duties violation: a user cannot hold both "
                "banking_maker and banking_checker."
            ),
        )

    settings = get_settings()
    if payload.is_synthetic and settings.operating_mode.upper() == "LIVE":
        raise HTTPException(
            status_code=403,
            detail="Cannot create synthetic accounts in LIVE operating mode.",
        )

    try:
        validate_strong_password(payload.password, email_norm)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    role_rows = db.execute(select(Role).where(Role.name.in_(payload.role_names))).scalars().all()
    if len(role_rows) != len(set(payload.role_names)):
        raise HTTPException(status_code=400, detail="One or more role names do not exist.")

    target_org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
        requested_org_id=payload.org_id,
    )

    user = User(
        org_id=target_org_id,
        email=email_norm,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
        is_synthetic=payload.is_synthetic,
        must_rotate_password=payload.require_password_rotation,
        password_updated_at=utc_now(),
    )
    db.add(user)
    db.flush()

    for role in role_rows:
        db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=principal.user.id))

    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_CREATED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"email": user.email, "roles": payload.role_names},
    )
    db.commit()
    db.refresh(user)
    return _to_summary(db, user)


@router.post("/{user_id}/roles", response_model=UserSummary)
def assign_roles(
    user_id: str,
    payload: AssignRolesRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("roles:assign"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")

    if "banking_maker" in payload.role_names and "banking_checker" in payload.role_names:
        raise HTTPException(
            status_code=400,
            detail=(
                "Separation of duties violation: banking_maker and "
                "banking_checker are mutually exclusive."
            ),
        )

    role_rows = db.execute(select(Role).where(Role.name.in_(payload.role_names))).scalars().all()
    if len(role_rows) != len(set(payload.role_names)):
        raise HTTPException(status_code=400, detail="One or more role names do not exist.")

    existing = db.execute(select(UserRole).where(UserRole.user_id == user.id)).scalars().all()
    for row in existing:
        db.delete(row)
    db.flush()

    for role in role_rows:
        db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=principal.user.id))

    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_ROLES_UPDATED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"roles": payload.role_names},
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/lock", response_model=UserSummary)
def lock_user(
    user_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    if user_id == principal.user.id:
        raise HTTPException(status_code=400, detail="Cannot lock your own active admin account.")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_locked = True
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_LOCKED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/unlock", response_model=UserSummary)
def unlock_user(
    user_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_locked = False
    user.failed_login_attempts = 0
    user.locked_until = None
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_UNLOCKED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/disable", response_model=UserSummary)
def disable_user(
    user_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    if user_id == principal.user.id:
        raise HTTPException(status_code=400, detail="Cannot disable your own active admin account.")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_active = False
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_reason="ACCOUNT_DISABLED_BY_ADMIN")
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_DISABLED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/enable", response_model=UserSummary)
def enable_user(
    user_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_active = True
    user.is_locked = False
    user.failed_login_attempts = 0
    user.locked_until = None
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_ENABLED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/reset-password", response_model=UserSummary)
def admin_reset_password(
    user_id: str,
    payload: AdminResetPasswordRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserSummary:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    try:
        validate_strong_password(payload.new_password, user.email)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    user.password_hash = hash_password(payload.new_password)
    user.must_rotate_password = payload.require_rotation
    user.password_updated_at = utc_now()
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_reason="ADMIN_PASSWORD_RESET")
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_PASSWORD_RESET",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"require_rotation": payload.require_rotation},
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return _to_summary(db, user)


@router.post("/{user_id}/revoke-sessions")
def admin_revoke_user_sessions(
    user_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int | str]:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    res = db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
        .values(is_revoked=True, revoked_reason="REVOKED_BY_ADMIN")
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="USER_SESSIONS_REVOKED",
        resource_type="user",
        resource_id=user.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"revoked_count": int(res.rowcount or 0)},
    )
    db.commit()
    invalidate_rbac_cache(user.id)
    return {"user_id": user.id, "sessions_revoked": int(res.rowcount or 0)}


@router.post("/legacy-seeded/require-rotation")
def enforce_legacy_seeded_rotation(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    """Require credential rotation and revoke active sessions on upgraded legacy seeded accounts."""
    legacy_users = (
        db.execute(select(User).where(User.is_synthetic.is_(True))).scalars().all()
    )
    revoked_sessions = 0
    for lu in legacy_users:
        lu.must_rotate_password = True
        r = db.execute(
            update(UserSession)
            .where(UserSession.user_id == lu.id, UserSession.is_revoked.is_(False))
            .values(is_revoked=True, revoked_reason="LEGACY_SEEDED_ROTATION_ENFORCED")
        )
        revoked_sessions += int(r.rowcount or 0)
        invalidate_rbac_cache(lu.id)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="LEGACY_SEEDED_ROTATION_ENFORCED",
        resource_type="iam",
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"flagged_users": len(legacy_users), "revoked_sessions": revoked_sessions},
    )
    db.commit()
    return {"flagged_users": len(legacy_users), "revoked_sessions": revoked_sessions}
