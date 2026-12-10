import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.crypto import DEFAULT_CRYPTO_SPEC
from app.core.rate_limit import DEFAULT_RATE_LIMIT_POLICY
from app.core.security import DEFAULT_SECURITY_POLICY
from app.database.session import build_async_engine, build_session_factory
from app.main import create_app
from app.models import Base


def test_development_settings_load_cleanly():
    settings = Settings(APP_ENV="development", APP_DEBUG=True)
    assert settings.is_development is True
    assert settings.is_production is False
    assert settings.api_prefix == "/v1"


def test_production_settings_reject_missing_or_placeholder_secrets():
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            APP_ENV="production",
            APP_DEBUG=False,
            DATABASE_URL="postgresql+asyncpg://postgres:CHANGE_ME@db.example.supabase.co:5432/postgres",
            ADMIN_SESSION_SECRET="CHANGE_ME_SECRET",
            LICENSE_PEPPER="",
            ES256_PRIVATE_KEY="",
            ES256_PUBLIC_KEY="",
        )
    message = str(exc_info.value)
    assert "DATABASE_URL" in message
    assert "ADMIN_SESSION_SECRET" in message
    assert "LICENSE_PEPPER" in message


def test_production_settings_reject_debug_true():
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            APP_ENV="production",
            APP_DEBUG=True,
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/db",
            ADMIN_SESSION_SECRET="a" * 32,
            LICENSE_PEPPER="b" * 32,
            ES256_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nplaceholder\n-----END PRIVATE KEY-----",
            ES256_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\nplaceholder\n-----END PUBLIC KEY-----",
        )
    assert "APP_DEBUG" in str(exc_info.value)


def test_production_settings_accept_valid_configuration():
    settings = Settings(
        APP_ENV="production",
        APP_DEBUG=False,
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/db",
        ADMIN_SESSION_SECRET="a" * 32,
        LICENSE_PEPPER="b" * 32,
        ES256_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nvalid\n-----END PRIVATE KEY-----",
        ES256_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\nvalid\n-----END PUBLIC KEY-----",
        ALLOWED_ORIGINS="https://admin.example.com",
    )
    assert settings.is_production is True
    assert settings.cors_origins == ["https://admin.example.com"]


def test_lazy_database_engine_skips_placeholder_url():
    engine = build_async_engine("postgresql+asyncpg://postgres:CHANGE_ME@localhost:5432/postgres")
    assert engine is None
    assert build_session_factory(engine) is None


def test_fastapi_startup_and_health_endpoint():
    settings = Settings(APP_ENV="test", APP_NAME="Comma Answer Licensing API")
    application = create_app(settings=settings)
    with TestClient(application) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {
            "status": "ok",
            "app": "Comma Answer Licensing API",
            "environment": "test",
        }
        assert application.state.engine is None


def test_stage2a_policy_constants_and_metadata_present():
    assert DEFAULT_SECURITY_POLICY.offline_grace_hours == 48
    assert DEFAULT_SECURITY_POLICY.gemini_mode == "BYOK"
    assert DEFAULT_CRYPTO_SPEC.lease_signing_algorithm == "ES256"
    assert DEFAULT_RATE_LIMIT_POLICY.window_seconds == 60
    assert Base.metadata is not None
    assert get_settings() is not None
