"""Export the versioned OpenAPI without opening a database or network connection."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from continuum_authorization.api.app import create_app
from continuum_authorization.api.auth import DatabaseTokenBackend
from continuum_authorization.config import Settings
from continuum_authorization.persistence.database import Database
from continuum_authorization.service import AuthorizationService


async def main():
    database = Database("sqlite+aiosqlite:///:memory:", allow_sqlite=True)
    settings = Settings(
        environment="test",
        database_url=database.url,
        cursor_secret="schema-export-only-key-at-least-32-bytes",
    )
    service = AuthorizationService(database, cursor_secret=settings.cursor_secret.get_secret_value().encode())
    app = create_app(service, DatabaseTokenBackend(service), settings=settings)
    destination = Path(__file__).resolve().parents[1] / "docs/openapi.json"
    destination.write_text(json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n")
    await database.dispose()
    print(destination)


if __name__ == "__main__":
    asyncio.run(main())
