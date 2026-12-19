import json
from types import SimpleNamespace

import httpx
import pytest

from perennial_authorization.api.app import create_app
from perennial_authorization.api.auth import DatabaseTokenBackend
from perennial_authorization.config import Settings
from perennial_authorization.development import DevelopmentHost, initialize_demo
from perennial_authorization.persistence.database import Database
from perennial_authorization.service import AuthorizationService


@pytest.fixture
async def api_stack(tmp_path, monkeypatch):
    directory = tmp_path / "demo"
    await initialize_demo(directory)
    monkeypatch.setenv("AUTH_ENVIRONMENT", "test")
    database = Database(f"sqlite+aiosqlite:///{directory}/authorization.db", allow_sqlite=True)
    service = AuthorizationService(database, host=DevelopmentHost(directory), cursor_secret=b"t" * 32)
    tokens = json.loads((directory / "credentials.json").read_text())
    settings = Settings(
        environment="test", database_url=database.url, cursor_secret="t" * 32, public_base_url="http://test"
    )
    backend = DatabaseTokenBackend(service)
    app = create_app(service, backend, settings=settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield SimpleNamespace(
            client=client,
            service=service,
            db=database,
            app=app,
            backend=backend,
            settings=settings,
            tokens=tokens,
            directory=directory,
            action=json.loads((directory / "action.json").read_text()),
            headers=lambda kind: {"Authorization": f"Bearer {tokens[kind]}"},
        )
    await database.dispose()
