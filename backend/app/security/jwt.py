"""Stateless HS256 JWT creation and strict verification via PyJWT."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import HTTPException, status
from jwt import InvalidTokenError

from app.config import settings

ALLOWED_JWT_ALGORITHMS = ["HS256"]
JWT_ISSUER = "threatnexus"


def create_access_token(
    *,
    subject: str,
    username: str,
    email: str,
    role: str,
    expires_minutes: int | None = None,
) -> tuple[str, datetime]:
    """Create a signed HS256 JWT access token and return (token, expires_at)."""
    now = datetime.now(timezone.utc)
    ttl = expires_minutes if expires_minutes is not None else settings.jwt_expire_minutes
    expires_at = now + timedelta(minutes=ttl)
    payload: dict[str, Any] = {
        "sub": subject,
        "username": username,
        "email": email,
        "role": role,
        "iss": JWT_ISSUER,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, expires_at


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and strictly verify an HS256 JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            issuer=JWT_ISSUER,
            options={
                "require": ["sub", "role", "exp", "iat", "iss"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
            },
        )
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload
