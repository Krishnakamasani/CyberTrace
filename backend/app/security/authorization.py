"""4-Role RBAC definitions and FastAPI authorization dependencies."""

from enum import Enum
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.security.authentication import get_current_user
from app.services.audit_service import record_audit_log


class Role(str, Enum):
    """Four canonical ThreatNexus SOC RBAC roles."""

    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    RESPONDER = "RESPONDER"
    VIEWER = "VIEWER"


ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.ADMIN: frozenset(
        {
            "iocs:read",
            "iocs:write",
            "intel:read",
            "intel:sync",
            "incidents:read",
            "incidents:write",
            "incidents:respond",
            "evidence:read",
            "evidence:write",
            "audit:read",
            "users:manage",
            "settings:manage",
        }
    ),
    Role.ANALYST: frozenset(
        {
            "iocs:read",
            "iocs:write",
            "intel:read",
            "intel:sync",
            "incidents:read",
            "incidents:write",
            "evidence:read",
        }
    ),
    Role.RESPONDER: frozenset(
        {
            "iocs:read",
            "intel:read",
            "incidents:read",
            "incidents:write",
            "incidents:respond",
            "evidence:read",
            "evidence:write",
        }
    ),
    Role.VIEWER: frozenset(
        {
            "iocs:read",
            "intel:read",
            "incidents:read",
            "evidence:read",
        }
    ),
}


def has_permission(role_value: str, permission: str) -> bool:
    """Return True if the given role grants the requested permission."""
    try:
        role = Role(role_value)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def require_roles(*allowed_roles: Role) -> Callable[..., User]:
    """Dependency enforcing that the authenticated user has one of allowed_roles."""
    allowed_values = {r.value for r in allowed_roles}

    def _checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed_values:
            record_audit_log(
                db,
                action="RBAC_DENIED",
                resource_type="endpoint",
                resource_id=request.url.path,
                actor=current_user,
                ip_address=request.client.host if request.client else None,
                detail=f"Role {current_user.role} denied; required one of {sorted(allowed_values)}",
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient role privileges ({current_user.role}).",
            )
        return current_user

    return _checker


def require_permission(permission: str) -> Callable[..., User]:
    """Dependency enforcing fine-grained RBAC permission from ROLE_PERMISSIONS."""

    def _checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if not has_permission(current_user.role, permission):
            record_audit_log(
                db,
                action="RBAC_DENIED",
                resource_type="permission",
                resource_id=permission,
                actor=current_user,
                ip_address=request.client.host if request.client else None,
                detail=f"Role {current_user.role} lacks permission '{permission}' on {request.url.path}",
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' lacks required permission '{permission}'.",
            )
        return current_user

    return _checker


def assert_same_org(
    actor: User,
    target_org_id: str | None,
    *,
    db: Session | None = None,
    resource_type: str = "resource",
    resource_id: str = "",
) -> None:
    """Enforce organization isolation (prevents cross-tenant BOLA/IDOR)."""
    actor_org = (getattr(actor, "org_id", None) or "default-org").strip()
    resource_org = (target_org_id or "default-org").strip()
    if actor_org != resource_org:
        if db is not None:
            record_audit_log(
                db,
                action="TENANT_ISOLATION_DENIED",
                resource_type=resource_type,
                resource_id=resource_id,
                actor=actor,
                detail=f"Blocked cross-org access from '{actor_org}' to '{resource_org}'",
                commit=True,
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for cross-organization resource.",
        )
