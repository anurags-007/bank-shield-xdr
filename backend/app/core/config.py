"""Application configuration for BANK-SHIELD XDR."""

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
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
    simulation_mode: bool = False
    operating_mode: str = "LIVE"  # LIVE | REPLAY | SIMULATION | TEST
    go_collector_health_url: str = ""

    # Database: Mode-namespaced SQLite default for Profile A local dev; PostgreSQL in Docker/Prod
    database_url: str = "sqlite:///./data/live/bankshield_live.db"
    valkey_url: str = ""
    bootstrap_token_file: str = "./data/live/.bootstrap_setup_token"  # noqa: S105
    enforce_privileged_mfa_in_live: bool = True

    # v2.2 Optional Distributed Enterprise Stack (Profile B; NOT_CONFIGURED by default in Profile A)
    default_org_id: str = "default-org"
    go_gateway_url: str = ""
    rust_worker_url: str = ""
    nats_url: str = ""
    nats_stream_name: str = "BSX_EVENTS"
    nats_dlq_stream_name: str = "BSX_DLQ"
    nats_token: str = ""
    opensearch_url: str = ""
    opensearch_user: str = ""
    opensearch_password: str = ""
    opensearch_ca_cert: str = ""
    opensearch_index_prefix: str = "bsx-events"
    otel_exporter_otlp_endpoint: str = ""

    # JWT & Auth
    jwt_secret_key: str = Field(default_factory=_default_ephemeral_secret)
    jwt_algorithm: str = "HS256"
    jwt_private_key_pem: str = ""
    jwt_public_key_pem: str = ""
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    mfa_issuer_name: str = "BANK-SHIELD-XDR"

    # KMS / Key Management (Phase 17A)
    kms_provider: str = "local"  # "local" (Profile A) or "openbao" (Profile B)
    master_kek_b64: str = ""
    master_key_file: str = "./data/.master_kek.bin"
    openbao_addr: str = ""
    openbao_token: str = ""
    openbao_role_id: str = ""
    openbao_secret_id: str = ""
    openbao_transit_mount: str = "transit"
    openbao_transit_key: str = "bankshield-kek"
    openbao_ca_cert: str = ""
    openbao_timeout_seconds: float = 3.0

    # Security Controls
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:4173,http://127.0.0.1:4173,http://localhost:3000"
    )
    allowed_external_feed_hosts: str = (
        "feodotracker.abuse.ch,urlhaus.abuse.ch,urlhaus-api.abuse.ch,"
        "mb-api.abuse.ch,www.cisa.gov,raw.githubusercontent.com,"
        "api.osv.dev,api.first.org"
    )
    allowed_oidc_jwks_hosts: str = ""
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
        profile = (info.data.get("deployment_profile") or "profile-a-lightweight").lower()
        is_persistent = app_env in {"production", "staging"} or "profile-b" in profile

        lower_v = v.lower()
        bad_markers = (
            "change_me",
            "dev-only",
            "changeme",
            "default-secret",
            "example",
            "test-secret",
        )
        is_placeholder = any(m in lower_v for m in bad_markers)
        # Require >= 32 chars (256-bit) and non-degenerate character diversity (>= 12 unique chars)
        low_entropy = len(v) < 32 or len(set(v)) < 12

        if is_placeholder or low_entropy:
            if is_persistent:
                raise ValueError(
                    "JWT_SECRET_KEY must be an explicitly provisioned, high-entropy "
                    "secret (>= 32 chars, >= 12 unique chars, non-placeholder) in "
                    "staging, production, and Profile B deployments."
                )
            return _default_ephemeral_secret()
        return v

    @field_validator("operating_mode")
    @classmethod
    def validate_operating_mode(cls, v: str) -> str:
        mode = v.strip().upper()
        if mode not in {"LIVE", "REPLAY", "SIMULATION", "TEST"}:
            raise ValueError("OPERATING_MODE must be LIVE, REPLAY, SIMULATION, or TEST.")
        return mode

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        alg = v.strip().upper()
        if alg not in {"HS256", "RS256"}:
            raise ValueError("Unsupported JWT algorithm; only HS256 and RS256 are allowed.")
        return alg

    @model_validator(mode="after")
    def validate_operating_mode_and_jwt_keys(self) -> "Settings":
        # Strictly isolate LIVE operating mode from synthetic/simulation execution
        if self.operating_mode == "LIVE":
            object.__setattr__(self, "simulation_mode", False)
        elif (
            self.operating_mode == "SIMULATION"
            and "simulation_mode" not in self.model_fields_set
        ):
            object.__setattr__(self, "simulation_mode", True)
        if self.jwt_algorithm == "RS256":
            priv = self.jwt_private_key_pem.strip()
            pub = self.jwt_public_key_pem.strip()
            if "BEGIN " not in priv or "BEGIN PUBLIC KEY" not in pub:
                raise ValueError(
                    "RS256 requires explicit asymmetric PEM keys "
                    "(jwt_private_key_pem and jwt_public_key_pem)."
                )
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_external_feed_hosts_set(self) -> set[str]:
        return {
            h.strip().lower().strip(".")
            for h in self.allowed_external_feed_hosts.split(",")
            if h.strip()
        }

    @property
    def allowed_oidc_jwks_hosts_set(self) -> set[str]:
        return {
            h.strip().lower().strip(".")
            for h in self.allowed_oidc_jwks_hosts.split(",")
            if h.strip()
        }

    @property
    def storage_namespace(self) -> str:
        return self.operating_mode.strip().lower() or "live"

    @property
    def resolved_database_url(self) -> str:
        """Resolve mode-isolated SQLite DB namespaces while honoring explicit non-default URLs."""
        raw = (self.database_url or "").strip()
        ns = self.storage_namespace
        default_sqlite_urls = {
            "",
            "sqlite:///./data/bankshield_xdr.db",
            "sqlite:///./data/live/bankshield_live.db",
            "sqlite:///./data/simulation/bankshield_simulation.db",
            "sqlite:///./data/replay/bankshield_replay.db",
            "sqlite:///./data/test/bankshield_test.db",
        }
        if raw in default_sqlite_urls:
            return f"sqlite:///./data/{ns}/bankshield_{ns}.db"
        return raw

    def mode_data_dir(self, subdir: str) -> Path:
        backend_root = Path(__file__).resolve().parents[2]
        p = (backend_root / "data" / self.storage_namespace / subdir).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    def assert_synthetic_allowed(self, operation: str = "synthetic telemetry") -> None:
        if self.operating_mode.upper() == "LIVE" or not self.simulation_mode:
            raise PermissionError(
                f"{operation} is strictly forbidden in {self.operating_mode.upper()} mode."
            )

    @property
    def is_sqlite(self) -> bool:
        return self.resolved_database_url.startswith("sqlite")

    def ensure_sqlite_dir(self) -> None:
        url = self.resolved_database_url
        if url.startswith("sqlite") and url != "sqlite:///:memory:":
            raw_path = url.replace("sqlite:///", "", 1)
            db_path = Path(raw_path)
            if db_path.parent:
                db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_sqlite_dir()
    return settings
