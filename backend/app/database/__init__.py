"""Database engine, declarative base, and GIN index exports."""

from app.database.base import Base, JSONBType, UUIDType, utc_now
from app.database.connection import SessionLocal, engine, get_db
from app.database.indexes import GIN_INDEX_DEFINITIONS, ensure_postgres_gin_indexes

__all__ = [
    "Base",
    "GIN_INDEX_DEFINITIONS",
    "JSONBType",
    "SessionLocal",
    "UUIDType",
    "engine",
    "ensure_postgres_gin_indexes",
    "get_db",
    "utc_now",
]
