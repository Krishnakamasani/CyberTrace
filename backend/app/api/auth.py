"""Authentication, 4-role RBAC user management, and ADMIN-only AuditLog endpoints."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.user import (
    AuditLogOut,
    LoginRequest,
    RegisterUserRequest,
    RoleUpdateRequest,
    TokenResponse,
    UserOut,
)
from app.security.authentication import authenticate_user, get_current_user
from app.security.authorization import Role, assert_same_org, require_roles
from app.security.jwt import create_access_token
from app.security.password import hash_password
from app.security.rate_limit import client_ip_from_request, rate_limiter
from app.services.audit_service import record_audit_log

router = APIRouter(tags=["Authentication & RBAC"])


@router.post("/api/auth/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticate user with bcrypt password and return HS256 JWT."""
    from app.config import settings

    client_ip = client_ip_from_request(request)
    rate_limiter.check(
        f"login:{client_ip}",
        limit=settings.rate_limit_login_per_min,
        window_seconds=60,
    )
    user = authenticate_user(db, payload.email, payload.password)
    if user is None:
        record_audit_log(
            db,
            action="AUTH_LOGIN_FAILED",
            resource_type="auth",
            resource_id=payload.email.strip().lower(),
            actor_username=payload.email.strip().lower()[:64] or "anonymous",
            actor_role="UNKNOWN",
            ip_address=client_ip,
            detail="Invalid email/username or password",
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token, expires_at = create_access_token(
        subject=str(user.id),
        username=user.username,
        email=user.email,
        role=user.role,
    )
    record_audit_log(
        db,
        action="AUTH_LOGIN",
        resource_type="user",
        resource_id=str(user.id),
        actor=user,
        ip_address=client_ip,
        detail="Issued HS256 JWT access token",
        commit=True,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.post("/api/auth/logout")
def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Record user logout event in AuditLog."""
    record_audit_log(
        db,
        action="AUTH_LOGOUT",
        resource_type="user",
        resource_id=str(current_user.id),
        actor=current_user,
        ip_address=request.client.host if request.client else None,
        detail="User signed out",
        commit=True,
    )
    return {"ok": True}


@router.get("/api/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    """Return the authenticated user's profile."""
    return UserOut.model_validate(current_user)


@router.get("/api/auth/users", response_model=list[UserOut])
def list_users(
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """List platform users in the caller's organization (ADMIN only)."""
    org_id = getattr(admin_user, "org_id", "default-org") or "default-org"
    users = db.scalars(
        select(User).where(User.org_id == org_id).order_by(User.created_at.asc())
    ).all()
    return [UserOut.model_validate(u) for u in users]


@router.post("/api/auth/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: RegisterUserRequest,
    request: Request,
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """Create a new user with bcrypt-hashed password and assigned RBAC role (ADMIN only)."""
    norm_username = payload.username.strip().lower()
    norm_email = str(payload.email).strip().lower()

    existing = db.scalar(
        select(User).where(or_(User.username == norm_username, User.email == norm_email))
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists.",
        )

    initials = "".join(part[0].upper() for part in payload.full_name.split()[:2]) or "TN"
    admin_org = getattr(admin_user, "org_id", "default-org") or "default-org"
    user = User(
        username=norm_username,
        email=norm_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role.value,
        org_id=payload.org_id if payload.org_id != "default-org" else admin_org,
        department=payload.department,
        avatar_initials=initials[:4],
    )
    db.add(user)
    db.flush()

    record_audit_log(
        db,
        action="AUTH_USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        actor=admin_user,
        ip_address=request.client.host if request.client else None,
        detail=f"Created user '{user.username}' with role {user.role}",
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/api/auth/users/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: uuid.UUID,
    payload: RoleUpdateRequest,
    request: Request,
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """Update a user's RBAC role across ADMIN/ANALYST/RESPONDER/VIEWER (ADMIN only)."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    assert_same_org(
        admin_user, target.org_id, db=db, resource_type="user", resource_id=str(target.id)
    )

    previous_role = target.role
    target.role = payload.role.value
    record_audit_log(
        db,
        action="ROLE_CHANGED",
        resource_type="user",
        resource_id=str(target.id),
        actor=admin_user,
        ip_address=request.client.host if request.client else None,
        detail=f"Changed role for '{target.username}' from {previous_role} to {target.role}",
        commit=False,
    )
    db.commit()
    db.refresh(target)
    return UserOut.model_validate(target)


@router.get("/api/audit-logs")
def list_audit_logs(
    action: str | None = Query(default=None),
    actor_username: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """Query immutable AuditLog entries (ADMIN only)."""
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))

    if action:
        stmt = stmt.where(AuditLog.action == action)
        count_stmt = count_stmt.where(AuditLog.action == action)
    if actor_username:
        stmt = stmt.where(AuditLog.actor_username == actor_username.lower())
        count_stmt = count_stmt.where(AuditLog.actor_username == actor_username.lower())
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
        count_stmt = count_stmt.where(AuditLog.resource_type == resource_type)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit)
    ).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "rows": [AuditLogOut.model_validate(r) for r in rows],
    }
