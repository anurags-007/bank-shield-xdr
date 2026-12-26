"""RBAC Roles and Permissions query endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.schemas import PermissionSummary, RoleSummary
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.models.iam import Permission, Role, RolePermission

router = APIRouter(prefix="/roles", tags=["RBAC Roles & Permissions"])


@router.get("", response_model=list[RoleSummary])
def list_roles(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("roles:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[RoleSummary]:
    roles = db.execute(select(Role).order_by(Role.name.asc())).scalars().all()
    results: list[RoleSummary] = []
    for role in roles:
        perm_codes = (
            db.execute(
                select(Permission.code)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role.id)
                .order_by(Permission.code.asc())
            )
            .scalars()
            .all()
        )
        results.append(
            RoleSummary(
                id=role.id,
                name=role.name,
                display_name=role.display_name,
                description=role.description,
                is_system_role=role.is_system_role,
                permissions=list(perm_codes),
            )
        )
    return results


@router.get("/permissions", response_model=list[PermissionSummary])
def list_permissions(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("roles:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[PermissionSummary]:
    perms = db.execute(select(Permission).order_by(Permission.code.asc())).scalars().all()
    return [
        PermissionSummary(
            code=p.code,
            resource=p.resource,
            action=p.action,
            description=p.description,
        )
        for p in perms
    ]
