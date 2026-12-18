from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = Field(default="agenttrust")
    app_env: Literal["development", "test", "staging", "production"] = Field(
        default="development"
    )
    database_url: str = Field(default="sqlite:///./agenttrust.db")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    jwt_issuer: str = Field(default="https://issuer.example.com")
    jwt_audience: str = Field(default="agenttrust-api")
    jwt_algorithm: Literal["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"] = Field(
        default="RS256"
    )
    jwt_public_key: str | None = Field(default=None)
    jwt_jwks_url: str | None = Field(default=None)
    enforce_https_jwks: bool = Field(default=True)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @model_validator(mode="after")
    def validate_security_configuration(self) -> "Settings":
        database_url_lower = self.database_url.lower()
        if not (database_url_lower.startswith("sqlite://") or "://" in database_url_lower):
            raise ValueError("DATABASE_URL must be a SQLAlchemy URL")

        if database_url_lower.startswith("postgresql") and not database_url_lower.startswith(
            "postgresql+psycopg://"
        ):
            raise ValueError(
                "PostgreSQL requires DATABASE_URL to start with "
                "'postgresql+psycopg://'. Install optional dependency with "
                "`python -m pip install -e '.[postgres]'`."
            )

        if self.jwt_public_key and self.jwt_jwks_url:
            raise ValueError("Configure only one of JWT_PUBLIC_KEY or JWT_JWKS_URL")

        if self.app_env in {"staging", "production"} and not (
            self.jwt_public_key or self.jwt_jwks_url
        ):
            raise ValueError(
                "JWT verification must be configured in staging/production environments"
            )

        if self.jwt_jwks_url and self.enforce_https_jwks:
            parsed = urlparse(self.jwt_jwks_url)
            if parsed.scheme != "https":
                raise ValueError("JWT_JWKS_URL must use https when ENFORCE_HTTPS_JWKS is true")

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
