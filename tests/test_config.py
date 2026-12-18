import pytest
from pydantic import ValidationError

from app.config import Settings, get_settings


def test_settings_loads_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APP_NAME", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("LOG_LEVEL", raising=False)

    settings = Settings()

    assert settings.app_name == "agenttrust"
    assert settings.database_url == "sqlite:///./agenttrust.db"
    assert settings.app_env == "development"
    assert settings.log_level == "INFO"


def test_get_settings_returns_cached_instance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_NAME", "agenttrust-test")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./cache-test.db")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")

    settings1 = get_settings()
    settings2 = get_settings()

    assert settings1 is settings2
    assert settings1.app_name == "agenttrust-test"
    assert settings1.database_url == "sqlite:///./cache-test.db"
    assert settings1.app_env == "test"
    assert settings1.log_level == "DEBUG"


def test_invalid_algorithm_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("JWT_PUBLIC_KEY", "dummy")

    with pytest.raises(ValidationError):
        Settings()


def test_rejects_both_static_key_and_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_PUBLIC_KEY", "dummy")
    monkeypatch.setenv("JWT_JWKS_URL", "https://issuer.example.com/.well-known/jwks.json")

    with pytest.raises(ValidationError):
        Settings()


def test_requires_jwt_verification_config_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("JWT_JWKS_URL", raising=False)

    with pytest.raises(ValidationError):
        Settings()


def test_rejects_insecure_jwks_url_when_https_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_JWKS_URL", "http://issuer.example.com/jwks")
    monkeypatch.setenv("ENFORCE_HTTPS_JWKS", "true")

    with pytest.raises(ValidationError):
        Settings()


def test_rejects_postgres_url_without_psycopg_dialect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost/dbname")

    with pytest.raises(ValidationError, match=r"postgresql\+psycopg://"):
        Settings()


def test_accepts_postgres_url_with_psycopg_dialect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost/dbname")
    settings = Settings()

    assert settings.database_url == "postgresql+psycopg://user:pass@localhost/dbname"
