"""Secure bcrypt password hashing and validation (direct bcrypt, zero passlib)."""

import bcrypt

from app.config import settings

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_BYTES = 72


def validate_password_strength(password: str) -> None:
    """Validate password length constraints including bcrypt's 72-byte ceiling."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_BYTES} UTF-8 bytes.")


def hash_password(password: str) -> str:
    """Hash a plaintext password using salted bcrypt."""
    validate_password_strength(password)
    salt = bcrypt.gensalt(rounds=settings.bcrypt_rounds)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash safely."""
    if not plain_password or not password_hash:
        return False
    plain_bytes = plain_password.encode("utf-8")
    if len(plain_bytes) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(plain_bytes, password_hash.encode("utf-8"))
    except ValueError:
        return False
