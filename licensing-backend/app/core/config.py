import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_PREFIX = "CHANGE_ME"


def _is_missing_or_placeholder(value: str) -> bool:
    stripped = value.strip()
    return (
        not stripped
        or _PLACEHOLDER_PREFIX in stripped
        or "[YOUR-DATABASE-PASSWORD]" in stripped
    )


class Settings(BaseSettings):
    """Environment-backed application configuration.

    Separates development, test, and production policies while preventing
    hardcoded secrets or accidental placeholder values in production.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="Comma Answer Licensing API", alias="APP_NAME")
    app_env: Literal["development", "test", "production"] = Field(
        default="development", alias="APP_ENV"
    )
    app_debug: bool = Field(default=False, alias="APP_DEBUG")
    api_prefix: str = Field(default="/v1", alias="API_PREFIX")

    database_url: str = Field(default="", alias="DATABASE_URL")
    admin_session_secret: str = Field(default="", alias="ADMIN_SESSION_SECRET")
    license_pepper: str = Field(default="", alias="LICENSE_PEPPER")
    es256_private_key: str = Field(default="", alias="ES256_PRIVATE_KEY")
    es256_public_key: str = Field(default="", alias="ES256_PUBLIC_KEY")
    redis_url: str = Field(default="", alias="REDIS_URL")
    allowed_origins: str = Field(default="", alias="ALLOWED_ORIGINS")

    # Stage 2C Admin Authentication, Session & MFA Policies
    admin_cookie_name: str = Field(default="ca_admin_session", alias="ADMIN_COOKIE_NAME")
    admin_csrf_cookie_name: str = Field(default="ca_admin_csrf", alias="ADMIN_CSRF_COOKIE_NAME")
    admin_session_ttl_minutes: int = Field(default=480, alias="ADMIN_SESSION_TTL_MINUTES")
    admin_session_idle_minutes: int = Field(default=60, alias="ADMIN_SESSION_IDLE_MINUTES")
    admin_pre_mfa_ttl_minutes: int = Field(default=10, alias="ADMIN_PRE_MFA_TTL_MINUTES")
    admin_max_failed_logins: int = Field(default=5, alias="ADMIN_MAX_FAILED_LOGINS")
    admin_lockout_minutes: int = Field(default=15, alias="ADMIN_LOCKOUT_MINUTES")
    admin_totp_issuer: str = Field(
        default="Comma Answer Licensing", alias="ADMIN_TOTP_ISSUER"
    )
    ip_hash_pepper: str = Field(default="", alias="IP_HASH_PEPPER")

    # Stage 2D Cryptographic, Challenge & Lease Policies
    es256_signing_key_id: str = Field(default="ca-lease-v1", alias="ES256_SIGNING_KEY_ID")
    challenge_ttl_seconds: int = Field(default=120, alias="CHALLENGE_TTL_SECONDS")
    allowed_clock_skew_seconds: int = Field(default=120, alias="ALLOWED_CLOCK_SKEW_SECONDS")
    offline_grace_hours: int = Field(default=48, alias="OFFLINE_GRACE_HOURS")
    product_identifier: str = Field(
        default="comma-answer-desktop", alias="PRODUCT_IDENTIFIER"
    )
    lease_refresh_interval_seconds: int = Field(
        default=21600, alias="LEASE_REFRESH_INTERVAL_SECONDS"
    )
    max_request_body_bytes: int = Field(default=65536, alias="MAX_REQUEST_BODY_BYTES")
    trust_proxy_headers: bool = Field(default=False, alias="TRUST_PROXY_HEADERS")
    uvicorn_workers: int = Field(default=1, ge=1, alias="WEB_CONCURRENCY")
    rate_limit_fail_closed_sensitive: bool = Field(
        default=True, alias="RATE_LIMIT_FAIL_CLOSED_SENSITIVE"
    )

    _ephemeral_admin_secret: str = PrivateAttr(default="")
    _ephemeral_license_pepper: str = PrivateAttr(default="")

    @field_validator("api_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            raise ValueError("API_PREFIX must start with '/'.")
        return cleaned.rstrip("/") or "/"

    @model_validator(mode="after")
    def validate_environment_policy(self) -> "Settings":
        if self.app_env == "production":
            if self.app_debug:
                raise ValueError("APP_DEBUG must be false when APP_ENV=production.")

            required_secrets = {
                "DATABASE_URL": self.database_url,
                "ADMIN_SESSION_SECRET": self.admin_session_secret,
                "LICENSE_PEPPER": self.license_pepper,
                "ES256_PRIVATE_KEY": self.es256_private_key,
                "ES256_PUBLIC_KEY": self.es256_public_key,
            }
            missing = [
                name for name, val in required_secrets.items() if _is_missing_or_placeholder(val)
            ]
            if missing:
                raise ValueError(
                    "Missing or placeholder required production settings: " + ", ".join(missing)
                )

            if len(self.admin_session_secret.strip()) < 32:
                raise ValueError("ADMIN_SESSION_SECRET must be at least 32 characters in production.")
            if len(self.license_pepper.strip()) < 32:
                raise ValueError("LICENSE_PEPPER must be at least 32 characters in production.")
            if not self.database_url.strip().startswith(
                ("postgresql+asyncpg://", "postgresql://", "postgres://")
            ):
                raise ValueError("DATABASE_URL must be a PostgreSQL URI in production.")
            if self.uvicorn_workers > 1 and _is_missing_or_placeholder(self.redis_url):
                raise ValueError(
                    "REDIS_URL is required in production when WEB_CONCURRENCY > 1."
                )
        else:
            if _is_missing_or_placeholder(self.admin_session_secret):
                self._ephemeral_admin_secret = secrets.token_urlsafe(48)
            if _is_missing_or_placeholder(self.license_pepper):
                self._ephemeral_license_pepper = secrets.token_urlsafe(48)

        return self

    @property
    def effective_admin_session_secret(self) -> str:
        """Return configured secret, or process-local ephemeral secret in non-production."""
        if not _is_missing_or_placeholder(self.admin_session_secret):
            return self.admin_session_secret.strip()
        if self.is_production:
            raise RuntimeError("ADMIN_SESSION_SECRET is required in production.")
        if not self._ephemeral_admin_secret:
            self._ephemeral_admin_secret = secrets.token_urlsafe(48)
        return self._ephemeral_admin_secret

    @property
    def effective_ip_pepper(self) -> str:
        if not _is_missing_or_placeholder(self.ip_hash_pepper):
            return self.ip_hash_pepper.strip()
        return self.effective_admin_session_secret

    @property
    def effective_license_pepper(self) -> str:
        """Return configured LICENSE_PEPPER, or ephemeral pepper in non-production."""
        if not _is_missing_or_placeholder(self.license_pepper):
            return self.license_pepper.strip()
        if self.is_production:
            raise RuntimeError("LICENSE_PEPPER is required in production.")
        if not self._ephemeral_license_pepper:
            self._ephemeral_license_pepper = secrets.token_urlsafe(48)
        return self._ephemeral_license_pepper

    @property
    def has_configured_es256_keys(self) -> bool:
        return not _is_missing_or_placeholder(self.es256_private_key)

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings instance."""
    return Settings()
