"""Application configuration for BANK-SHIELD XDR."""

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_ephemeral_secret() -> str:
    return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "BANK-SHIELD XDR"
    app_version: str = "0.1.0"
    app_env: str = "development"
    deployment_profile: str = "profile-a-lightweight"
    display_timezone: str = "Asia/Kolkata"
    debug: bool = False
    simulation_mode: bool = True

    # Database: SQLite bare-metal default for Profile A local dev; PostgreSQL in Docker/Prod
    database_url: str = "sqlite:///./data/bankshield_xdr.db"
    valkey_url: str = ""

    # JWT & Auth
    jwt_secret_key: str = Field(default_factory=_default_ephemeral_secret)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    mfa_issuer_name: str = "BANK-SHIELD-XDR"

    # Security Controls
    cors_origins: str = "http://localhost:5173,http://localhost:3000"
    max_login_attempts: int = 5
    lockout_minutes: int = 15
    rate_limit_requests_per_minute: int = 120
    max_request_body_bytes: int = 1_048_576  # 1 MiB

    # Seeding (never commit real passwords)
    seed_default_admin_email: str = "soc.admin@bankshield.local"
    seed_default_password: str = ""

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret(cls, v: str, info) -> str:
        app_env = (info.data.get("app_env") or "development").lower()
        if v.startswith("CHANGE_ME") or len(v) < 32:
            if app_env == "production":
                raise ValueError(
                    "JWT_SECRET_KEY must be at least 32 characters and not a "
                    "placeholder in production."
                )
            return _default_ephemeral_secret()
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def ensure_sqlite_dir(self) -> None:
        if self.is_sqlite and self.database_url != "sqlite:///:memory:":
            raw_path = self.database_url.replace("sqlite:///", "", 1)
            db_path = Path(raw_path)
            if db_path.parent:
                db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_sqlite_dir()
    return settings
