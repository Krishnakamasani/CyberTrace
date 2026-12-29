"""Persisted User/Org Settings & Hashed CSPRNG API Key Lifecycle Routes (GAP-009)."""

from __future__ import annotations

import hashlib
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.database.connection import get_db
from app.models.settings import ApiKey, OrgSettings, UserSettings
from app.models.user import User
from app.schemas.report import (
    ApiKeyOut,
    ApiKeyRotateRequest,
    SettingsUpdateRequest,
)
from app.security.authentication import get_current_user
from app.security.authorization import Role, assert_same_org, require_roles
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/api/settings", tags=["Settings & API Keys"])


def _get_or_init_user_settings(db: Session, user: User) -> UserSettings:
    org_id = getattr(user, "org_id", "default-org") or "default-org"
    row = db.scalar(select(UserSettings).where(UserSettings.user_id == user.id))
    if row is None:
        row = UserSettings(
            user_id=user.id,
            org_id=org_id,
            theme="dark",
            utc_timestamps=False,
            notifications={
                "criticalAlerts": True,
                "incidentTransitions": True,
                "simulatedFeedSync": False,
                "minSeverity": "HIGH",
            },
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def _get_or_init_org_settings(db: Session, org_id: str) -> OrgSettings:
    row = db.scalar(select(OrgSettings).where(OrgSettings.org_id == org_id))
    if row is None:
        row = OrgSettings(
            org_id=org_id,
            api_timeout_ms=15000,
            min_alert_severity="HIGH",
            require_reauth_destructive=True,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


@router.get("")
def get_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return user preferences, org settings, and masked API key metadata (never secrets)."""
    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    user_cfg = _get_or_init_user_settings(db, current_user)
    org_cfg = _get_or_init_org_settings(db, org_id)
    keys = db.scalars(
        select(ApiKey)
        .where(ApiKey.org_id == org_id)
        .order_by(ApiKey.created_at.desc())
        .limit(20)
    ).all()

    return {
        "user_settings": {
            "theme": user_cfg.theme,
            "utc_timestamps": user_cfg.utc_timestamps,
            "notifications": user_cfg.notifications,
            "updated_at": user_cfg.updated_at.isoformat(),
        },
        "org_settings": {
            "org_id": org_cfg.org_id,
            "api_timeout_ms": org_cfg.api_timeout_ms,
            "min_alert_severity": org_cfg.min_alert_severity,
            "require_reauth_destructive": org_cfg.require_reauth_destructive,
            "updated_at": org_cfg.updated_at.isoformat(),
        },
        "api_keys": [ApiKeyOut.model_validate(k) for k in keys],
    }


@router.put("")
def update_settings(
    payload: SettingsUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Persist user preferences (any role) and org settings (ADMIN only) (GAP-009)."""
    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    if payload.org_settings is not None and current_user.role != Role.ADMIN.value:
        record_audit_log(
            db,
            action="RBAC_DENIED",
            resource_type="org_settings",
            resource_id=org_id,
            actor=current_user,
            ip_address=request.client.host if request.client else None,
            detail="Non-admin attempted to modify organization settings",
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only ADMIN may modify organization settings.",
        )

    user_cfg = _get_or_init_user_settings(db, current_user)
    if payload.user_settings is not None:
        user_cfg.theme = payload.user_settings.theme
        user_cfg.utc_timestamps = payload.user_settings.utc_timestamps
        user_cfg.notifications = dict(payload.user_settings.notifications)
        user_cfg.updated_at = utc_now()

    org_cfg = _get_or_init_org_settings(db, org_id)
    if payload.org_settings is not None:
        org_cfg.api_timeout_ms = payload.org_settings.api_timeout_ms
        org_cfg.min_alert_severity = payload.org_settings.min_alert_severity
        org_cfg.require_reauth_destructive = payload.org_settings.require_reauth_destructive
        org_cfg.updated_by = current_user.id
        org_cfg.updated_at = utc_now()

    record_audit_log(
        db,
        action="SETTINGS_UPDATED",
        resource_type="settings",
        resource_id=org_id,
        actor=current_user,
        ip_address=request.client.host if request.client else None,
        detail="Updated persisted platform settings",
        commit=False,
    )
    db.commit()
    db.refresh(user_cfg)
    db.refresh(org_cfg)
    return {
        "ok": True,
        "user_settings": {
            "theme": user_cfg.theme,
            "utc_timestamps": user_cfg.utc_timestamps,
            "notifications": user_cfg.notifications,
            "updated_at": user_cfg.updated_at.isoformat(),
        },
        "org_settings": {
            "org_id": org_cfg.org_id,
            "api_timeout_ms": org_cfg.api_timeout_ms,
            "min_alert_severity": org_cfg.min_alert_severity,
            "require_reauth_destructive": org_cfg.require_reauth_destructive,
            "updated_at": org_cfg.updated_at.isoformat(),
        },
    }


@router.post("/api-keys/rotate")
def rotate_api_key(
    request: Request,
    payload: ApiKeyRotateRequest | None = None,
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """Generate a CSPRNG API key, store SHA-256 hash only, revoke active keys with same name, and return secret ONCE."""
    org_id = getattr(admin_user, "org_id", "default-org") or "default-org"
    key_name = (payload.name if payload else "primary").strip()
    now = utc_now()

    # Revoke prior active keys with matching name inside same organization
    prior_keys = db.scalars(
        select(ApiKey).where(
            ApiKey.org_id == org_id,
            ApiKey.name == key_name,
            ApiKey.is_revoked.is_(False),
        )
    ).all()
    for pk in prior_keys:
        pk.is_revoked = True
        pk.revoked_at = now

    raw_secret = f"tnx_{secrets.token_urlsafe(32)}"
    digest = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    key_row = ApiKey(
        org_id=org_id,
        created_by=admin_user.id,
        name=key_name,
        key_prefix=raw_secret[:8],
        last4=raw_secret[-4:],
        key_hash=digest,
        is_revoked=False,
        created_at=now,
    )
    db.add(key_row)
    db.flush()

    record_audit_log(
        db,
        action="API_KEY_ROTATED",
        resource_type="api_key",
        resource_id=str(key_row.id),
        actor=admin_user,
        ip_address=request.client.host if request and request.client else None,
        detail=f"Rotated API key '{key_name}' (last4={key_row.last4})",
        commit=False,
    )
    db.commit()
    db.refresh(key_row)

    return {
        "api_key": ApiKeyOut.model_validate(key_row),
        "masked_key": f"{key_row.key_prefix}••••••••{key_row.last4}",
        "one_time_token": raw_secret,
    }


@router.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    admin_user: User = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
):
    """Revoke an organization API key (ADMIN only) (GAP-009)."""
    key_row = db.get(ApiKey, key_id)
    if key_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    assert_same_org(
        admin_user, key_row.org_id, db=db, resource_type="api_key", resource_id=str(key_id)
    )
    if not key_row.is_revoked:
        key_row.is_revoked = True
        key_row.revoked_at = utc_now()
        record_audit_log(
            db,
            action="API_KEY_REVOKED",
            resource_type="api_key",
            resource_id=str(key_row.id),
            actor=admin_user,
            ip_address=request.client.host if request.client else None,
            detail=f"Revoked API key '{key_row.name}' (last4={key_row.last4})",
            commit=False,
        )
        db.commit()
        db.refresh(key_row)
    return {"ok": True, "api_key": ApiKeyOut.model_validate(key_row)}
