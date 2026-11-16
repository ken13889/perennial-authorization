"""Explicit process configuration. Development authentication never activates implicitly."""

from __future__ import annotations

import os
from typing import Literal
from urllib.parse import urlsplit

from continuum_authorization_contracts import StrictModel
from pydantic import Field, SecretStr, model_validator


class Settings(StrictModel):
    environment: Literal["production", "development", "test"] = "production"
    database_url: SecretStr
    cursor_secret: SecretStr
    public_base_url: str = "http://127.0.0.1:8080"
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=16_777_216)
    request_timeout_seconds: float = Field(default=10, gt=0, le=60)
    host_factory: str | None = None

    @model_validator(mode="after")
    def safe_configuration(self) -> Settings:
        parsed = urlsplit(self.public_base_url)
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError("public_base_url must be an HTTP(S) origin without credentials")
        if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValueError("public_base_url must be an origin without path, query or fragment")
        if len(self.cursor_secret.get_secret_value().encode()) < 32:
            raise ValueError("cursor_secret must contain at least 32 bytes")
        if self.environment == "production":
            if parsed.scheme != "https":
                raise ValueError("production public_base_url requires HTTPS")
            if not self.database_url.get_secret_value().startswith("postgresql+psycopg://"):
                raise ValueError("production requires PostgreSQL with the psycopg async dialect")
        return self

    @classmethod
    def from_env(cls) -> Settings:
        def required(name: str) -> str:
            value = os.environ.get(name)
            if not value:
                raise ValueError(f"Required configuration {name} is missing")
            return value

        return cls(
            environment=os.environ.get("AUTH_ENVIRONMENT", "production"),
            database_url=required("AUTH_DATABASE_URL"),
            cursor_secret=required("AUTH_CURSOR_SECRET"),
            public_base_url=os.environ.get("AUTH_PUBLIC_BASE_URL", "http://127.0.0.1:8080"),
            host_factory=os.environ.get("AUTH_HOST_FACTORY") or None,
        )
