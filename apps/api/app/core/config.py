"""Configuration settings for SENTINEL API using pydantic-settings."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("sentinel.security")

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testclient"})
_WEAK_SECRETS = frozenset({
    "change_me",
    "change_me_in_prod",
    "changeme",
    "password",
    "secret",
    "sentinel",
    "admin",
    "test",
    "123456",
    "default",
    "dev-local-jwt-secret-change-in-production-32bytes",
})


def _is_weak_secret(value: str) -> bool:
    cleaned = value.strip().lower()
    if not cleaned:
        return False
    return cleaned in _WEAK_SECRETS or cleaned.startswith("change_me")


class Settings(BaseSettings):
    """Strongly typed application configuration."""

    APP_HOST: str = "127.0.0.1"
    DATABASE_URL: str = "sqlite:///./sentinel.db"
    REDIS_URL: str = ""
    POSTGRES_PASSWORD: str = ""
    REDIS_PASSWORD: str = ""

    LLM_PROVIDER: str = "mock"
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_API_KEY: str = ""
    LLM_API_URL: str = "https://api.openai.com/v1"
    LLM_TIMEOUT_SECONDS: float = 30.0
    LLM_MOCK_ENABLED: bool = False

    THREAT_INTEL_PROVIDER: str = "not_configured"
    THREAT_INTEL_API_KEY: str = ""
    THREAT_INTEL_BLOCKLIST_PATH: str = ""
    GEOLOCATION_PROVIDER: str = "not_configured"
    GEOLOCATION_API_KEY: str = ""
    AUTH_LIVE_DNS_ENABLED: bool = False

    STORE_RAW_EMAIL: bool = True
    MAX_UPLOAD_SIZE: int = 10_485_760
    DEMO_MODE: bool = False
    UPLOAD_DIR: str = "/tmp/sentinel/uploads"  # noqa: S108 - mounted ephemeral tmpfs/volume in container deployments
    THREAT_MEMORY_PATH: str = ""
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"
    API_AUTH_KEY: str = ""
    ADMIN_API_KEY: str = ""
    ANALYST_API_KEY: str = ""
    VIEWER_API_KEY: str = ""
    ADMIN_API_KEY_HASH: str = ""
    ANALYST_API_KEY_HASH: str = ""
    VIEWER_API_KEY_HASH: str = ""
    AUTH_ENFORCE: bool = True

    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_DEFAULT: str = "120/minute"
    RATE_LIMIT_UPLOAD: str = "15/minute"
    RATE_LIMIT_EXPENSIVE: str = "6/minute"

    MAX_ATTACHMENTS: int = 50
    MAX_URLS: int = 200
    MAX_INDICATORS: int = 500
    MAX_MIME_DEPTH: int = 10
    MAX_EMAIL_PARTS: int = 500
    MAX_HEADER_COUNT: int = 100
    MAX_HEADER_LENGTH: int = 1000
    MAX_PARSE_SECONDS: float = 5.0
    MAX_DECOMPRESSION_BYTES: int = 25 * 1024 * 1024
    MAX_DECOMPRESSION_RATIO: float = 100.0
    MAX_AI_BODY_CHARS: int = 4000
    SCORE_VERSION: str = "2026.10"
    TRUSTED_AUTHSERV_IDS: str = ""
    TRUSTED_PROXY_IPS: str = ""
    ML_MODEL_SHA256: str = ""
    ML_MODEL_SIGNING_KEY: str = ""
    ML_RUNTIME_MODEL_PATH: str = ""

    JWT_SECRET: str = ""
    JWT_ACCESS_MINUTES: int = 15
    REFRESH_TOKEN_DAYS: int = 7
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15

    OIDC_ENABLED: bool = False
    OIDC_ISSUER: str = ""
    OIDC_CLIENT_ID: str = ""
    OIDC_CLIENT_SECRET: str = ""
    OIDC_REDIRECT_URI: str = ""
    OIDC_ALLOWED_DOMAINS: str = ""
    OIDC_DEFAULT_TENANT_SLUG: str = "default"

    JOB_QUEUE_MODE: str = "auto"
    JOB_QUEUE_NAME: str = "sentinel-analysis"
    WORKER_MAX_RETRIES: int = 3
    WORKER_RETRY_INTERVALS: str = "2,10,30"
    WORKER_JOB_TIMEOUT_SECONDS: int = 60
    WORKER_CPU_LIMIT_SECONDS: int = 45
    WORKER_MEMORY_LIMIT_MB: int = 1024
    WORKER_TENANT_MAX_QUEUED: int = 50
    WORKER_TENANT_MAX_CONCURRENT: int = 4
    WORKER_INFLIGHT_TTL_SECONDS: int = 3600

    PROVIDER_CB_FAILURE_THRESHOLD: int = 3
    PROVIDER_CB_RESET_SECONDS: float = 30.0
    PROVIDER_RETRY_ATTEMPTS: int = 2
    PROVIDER_RETRY_BASE_SECONDS: float = 0.05
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 300
    THREAT_INTEL_TIMEOUT_SECONDS: float = 5.0

    CONNECTORS_ENABLED: bool = False
    OUTBOUND_INTEGRATIONS_ENABLED: bool = False
    CREDENTIALS_MASTER_KEY: str = ""
    CREDENTIALS_MASTER_KEY_PREVIOUS: str = ""
    CONNECTOR_SYNC_MAX_MESSAGES: int = 25
    CONNECTOR_HTTP_TIMEOUT_SECONDS: float = 15.0
    OUTBOUND_HTTP_TIMEOUT_SECONDS: float = 10.0
    UI_BASE_URL: str = "http://localhost:3000"
    CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP: bool = False
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"
    OTEL_ENABLED: bool = False
    OTEL_SERVICE_NAME: str = "sentinel-api"
    OTEL_EXPORTER_OTLP_ENDPOINT: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()


def validate_runtime_security(bind_host: str | None = None, db_has_active_keys: bool = False) -> None:
    """Fail closed when configuration violates runtime security invariants."""
    effective_host = (bind_host or settings.APP_HOST).strip().lower()

    if settings.DEMO_MODE:
        if effective_host not in _LOCALHOST_HOSTS:
            raise RuntimeError(
                f"DEMO_MODE=true is restricted to localhost bind addresses (127.0.0.1, localhost, ::1); got {effective_host!r}"
            )
        logger.warning(
            "SECURITY WARNING: DEMO_MODE=true is active on %s (AUTH_ENFORCE=%s). "
            "Do not use DEMO_MODE outside local development.",
            effective_host,
            settings.AUTH_ENFORCE,
        )
        return

    configured_keys = (
        settings.ADMIN_API_KEY,
        settings.ANALYST_API_KEY,
        settings.VIEWER_API_KEY,
        settings.API_AUTH_KEY,
    )
    configured_hashes = (
        settings.ADMIN_API_KEY_HASH,
        settings.ANALYST_API_KEY_HASH,
        settings.VIEWER_API_KEY_HASH,
    )

    has_jwt_auth = bool(settings.JWT_SECRET.strip())

    if not settings.AUTH_ENFORCE or not (
        any(configured_keys) or any(configured_hashes) or db_has_active_keys or has_jwt_auth
    ):
        raise RuntimeError(
            "Production configuration requires DEMO_MODE=false, AUTH_ENFORCE=true, "
            "and at least one non-empty API authentication key, hash, or JWT secret"
        )

    for label, secret_val in (
        ("POSTGRES_PASSWORD", settings.POSTGRES_PASSWORD),
        ("REDIS_PASSWORD", settings.REDIS_PASSWORD),
        ("ML_MODEL_SIGNING_KEY", settings.ML_MODEL_SIGNING_KEY),
        ("JWT_SECRET", settings.JWT_SECRET),
        ("OIDC_CLIENT_SECRET", settings.OIDC_CLIENT_SECRET),
        ("CREDENTIALS_MASTER_KEY", settings.CREDENTIALS_MASTER_KEY),
        ("CREDENTIALS_MASTER_KEY_PREVIOUS", settings.CREDENTIALS_MASTER_KEY_PREVIOUS),
        ("ADMIN_API_KEY", settings.ADMIN_API_KEY),
        ("ANALYST_API_KEY", settings.ANALYST_API_KEY),
        ("VIEWER_API_KEY", settings.VIEWER_API_KEY),
        ("API_AUTH_KEY", settings.API_AUTH_KEY),
    ):
        if _is_weak_secret(secret_val):
            raise RuntimeError(
                f"Production configuration requires non-default, strong credentials: {label} uses a default or weak placeholder"
            )

    if settings.JWT_SECRET.strip() and len(settings.JWT_SECRET.strip()) < 32:
        raise RuntimeError("Production configuration requires JWT_SECRET to be at least 32 characters")

    if settings.OIDC_ENABLED:
        missing_oidc = [
            name
            for name, val in (
                ("OIDC_ISSUER", settings.OIDC_ISSUER),
                ("OIDC_CLIENT_ID", settings.OIDC_CLIENT_ID),
                ("OIDC_CLIENT_SECRET", settings.OIDC_CLIENT_SECRET),
                ("OIDC_REDIRECT_URI", settings.OIDC_REDIRECT_URI),
                ("JWT_SECRET", settings.JWT_SECRET),
            )
            if not val.strip()
        ]
        if missing_oidc:
            raise RuntimeError(
                f"OIDC_ENABLED=true requires non-empty settings: {', '.join(missing_oidc)}"
            )

    for key_name, key_val in (
        ("ADMIN_API_KEY", settings.ADMIN_API_KEY),
        ("ANALYST_API_KEY", settings.ANALYST_API_KEY),
        ("VIEWER_API_KEY", settings.VIEWER_API_KEY),
        ("API_AUTH_KEY", settings.API_AUTH_KEY),
    ):
        if key_val and len(key_val.strip()) < 12:
            raise RuntimeError(
                f"Production configuration requires {key_name} to be at least 12 characters"
            )

    db_url = settings.DATABASE_URL.strip()
    if db_url.startswith("postgres"):
        parsed_db = urlsplit(db_url)
        if not parsed_db.password:
            raise RuntimeError("Production configuration requires a database password in DATABASE_URL")
        if _is_weak_secret(parsed_db.password):
            raise RuntimeError(
                "Production configuration requires non-default, strong credentials: DATABASE_URL password uses a default or weak placeholder"
            )

    redis_url = settings.REDIS_URL.strip()
    if redis_url:
        parsed_redis = urlsplit(redis_url)
        if not parsed_redis.password:
            raise RuntimeError("Production configuration requires an authenticated REDIS_URL with a password")
        if _is_weak_secret(parsed_redis.password):
            raise RuntimeError(
                "Production configuration requires non-default, strong credentials: REDIS_URL password uses a default or weak placeholder"
            )

    origins = [origin.strip() for origin in settings.CORS_ORIGINS.split(",") if origin.strip()]
    if "*" in origins:
        raise RuntimeError("Production configuration requires explicit CORS_ORIGINS without wildcard '*'")

    queue_mode = settings.JOB_QUEUE_MODE.strip().lower()
    if queue_mode not in {"auto", "redis", "inline"}:
        raise RuntimeError(
            f"Invalid JOB_QUEUE_MODE={settings.JOB_QUEUE_MODE!r}; expected one of 'auto', 'redis', or 'inline'"
        )
    if queue_mode == "redis" and not redis_url:
        raise RuntimeError("JOB_QUEUE_MODE=redis requires a non-empty authenticated REDIS_URL")

    if settings.CREDENTIALS_MASTER_KEY.strip():
        from app.services.crypto import parse_master_key

        parse_master_key(settings.CREDENTIALS_MASTER_KEY)
    if settings.CREDENTIALS_MASTER_KEY_PREVIOUS.strip():
        from app.services.crypto import parse_master_key

        parse_master_key(settings.CREDENTIALS_MASTER_KEY_PREVIOUS)
    if (
        settings.CONNECTORS_ENABLED or settings.OUTBOUND_INTEGRATIONS_ENABLED
    ) and not settings.CREDENTIALS_MASTER_KEY.strip():
        raise RuntimeError(
            "CONNECTORS_ENABLED=true or OUTBOUND_INTEGRATIONS_ENABLED=true requires a valid 32-byte CREDENTIALS_MASTER_KEY"
        )
