"""Runtime configuration, read from the environment (and `.env` when present)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True
    )

    # Upstream geo-targeted residential proxy that mitmproxy chains to (optional).
    proxy_url: str | None = Field(default=None, alias="PROXY_URL")
    # Where Playwright sends traffic: the mitmproxy listener inside honeypot_net.
    mitm_proxy_url: str = Field(default="http://mitmproxy:8080", alias="MITM_PROXY_URL")

    ingest_webhook_url: HttpUrl | None = Field(default=None, alias="INGEST_WEBHOOK_URL")
    ingest_api_key: SecretStr | None = Field(default=None, alias="INGEST_API_KEY")

    target_metro: str = Field(default="Indianapolis, IN", alias="TARGET_METRO")
    sensor_id: str = Field(default="lure-sensor-01", alias="SENSOR_ID")

    capture_dir: Path = Field(default=Path("/data/captures"), alias="CAPTURE_DIR")
    profiles_dir: Path = Field(default=Path("/data/profiles"), alias="PROFILES_DIR")
    staging_db: Path = Field(default=Path("/data/staging/telemetry.db"), alias="STAGING_DB")

    retention_days: int = Field(default=14, alias="RETENTION_DAYS")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
