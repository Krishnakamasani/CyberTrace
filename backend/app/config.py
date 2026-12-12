"""Application configuration loaded via Pydantic Settings."""

from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for ThreatNexus backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ThreatNexus API"
    app_version: str = "2.0.0"
    environment: str = "development"

    database_url: str = Field(
        default="postgresql+psycopg://threatnexus:password@localhost:5432/threatnexus"
    )
    sql_echo: bool = False

    # Security: HS256 secret (override via JWT_SECRET env var in production)
    jwt_secret: str = Field(
        default="threatnexus-dev-jwt-secret-key-change-in-production-2026"
    )
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 240
    bcrypt_rounds: int = 12

    # External threat intelligence collectors (leave blank for synthetic fallback)
    misp_url: str = ""
    misp_api_key: str = ""
    misp_verify_ssl: bool = True

    taxii_url: str = ""
    taxii_collection_id: str = ""
    taxii_username: str = ""
    taxii_password: str = ""

    threat_feed_urls: str = ""
    collector_timeout_seconds: float = 10.0

    # Optional external LLM keys (deterministic offline fallback works with zero keys)
    gemini_api_key: str = ""
    openai_api_key: str = ""

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def feed_url_list(self) -> List[str]:
        return [u.strip() for u in self.threat_feed_urls.split(",") if u.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


settings = get_settings()
