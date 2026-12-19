"""Async transactions, explicit migration and fail-closed schema readiness."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import event, inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from perennial_authorization.errors import AuthorizationError

from .models import Base, OwnerState

SCHEMA_HEAD = "0002"


def _verify_structure(inspector, dialect) -> None:
    """Validate columns and uniqueness before trusting a migration revision marker."""
    for name, table in Base.metadata.tables.items():
        columns = {column["name"]: column for column in inspector.get_columns(name)}
        if set(columns) != set(table.columns.keys()):
            raise AuthorizationError(
                "schema_incomplete", "Versioned database has unexpected columns.", status_code=503
            )
        for column in table.columns:
            actual = columns[column.name]
            if actual["nullable"] != column.nullable:
                raise AuthorizationError(
                    "schema_incomplete",
                    "Versioned database has incompatible column constraints.",
                    status_code=503,
                )
            if (
                str(actual["type"].compile(dialect=dialect)).upper()
                != str(column.type.compile(dialect=dialect)).upper()
            ):
                raise AuthorizationError(
                    "schema_incomplete", "Versioned database has incompatible column types.", status_code=503
                )
        if inspector.get_pk_constraint(name)["constrained_columns"] != [
            column.name for column in table.primary_key.columns
        ]:
            raise AuthorizationError(
                "schema_incomplete", "Versioned database has incompatible primary keys.", status_code=503
            )
        expected_unique = {
            tuple(column.name for column in constraint.columns)
            for constraint in table.constraints
            if constraint.__class__.__name__ == "UniqueConstraint"
        }
        actual_unique = {
            tuple(constraint["column_names"]) for constraint in inspector.get_unique_constraints(name)
        }
        if expected_unique != actual_unique:
            raise AuthorizationError(
                "schema_incomplete",
                "Versioned database has incompatible uniqueness constraints.",
                status_code=503,
            )


class Database:
    def __init__(self, url: str, *, allow_sqlite: bool = False):
        self.url = url
        self._ready = False
        self.is_sqlite = url.startswith("sqlite+")
        if self.is_sqlite and not allow_sqlite:
            raise ValueError("SQLite is available only through explicit development/test selection.")
        if not self.is_sqlite and not url.startswith("postgresql+psycopg://"):
            raise ValueError("Use postgresql+psycopg:// for production.")
        kwargs = {"connect_args": {"timeout": 30}} if self.is_sqlite else {"pool_pre_ping": True}
        self.engine = create_async_engine(url, **kwargs)
        if self.is_sqlite:

            @event.listens_for(self.engine.sync_engine, "connect")
            def configure_sqlite(connection, _):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=30000")
                cursor.close()

        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def transaction(self, owner_id: str | None = None) -> AsyncIterator[AsyncSession]:
        """Serialize mutations per owner, giving the decision feed a commit-safe frontier.

        No caller may await an external provider while this context is open. PostgreSQL
        row locks are cross-process; SQLite uses an explicit write transaction for tests.
        """
        if not self._ready:
            await self.check_ready()
        async with self.sessions() as session:
            async with session.begin():
                if self.is_sqlite:
                    await session.execute(text("BEGIN IMMEDIATE"))
                if owner_id is not None:
                    if self.is_sqlite:
                        from sqlalchemy.dialects.sqlite import insert
                    else:
                        from sqlalchemy.dialects.postgresql import insert
                    stmt = insert(OwnerState).values(owner_id=owner_id, epoch=uuid4().hex, next_sequence=0)
                    await session.execute(stmt.on_conflict_do_nothing(index_elements=["owner_id"]))
                    await session.execute(
                        select(OwnerState).where(OwnerState.owner_id == owner_id).with_for_update()
                    )
                yield session

    async def migrate(self) -> None:
        """Apply only recognized ordered upgrades; never infer or reset a database."""
        self._ready = False
        async with self.engine.connect() as connection:

            def preflight(sync):
                inspector = inspect(sync)
                names = set(inspector.get_table_names())
                allowed = set(Base.metadata.tables) | {"alembic_version"}
                if names - allowed:
                    raise AuthorizationError(
                        "schema_unknown",
                        "Database contains an unknown schema; migration refused.",
                        status_code=503,
                    )
                if names and "alembic_version" not in names:
                    raise AuthorizationError(
                        "schema_incomplete",
                        "Unversioned nonempty database cannot be migrated.",
                        status_code=503,
                    )
                if "alembic_version" in names:
                    versions = list(sync.execute(text("SELECT version_num FROM alembic_version")).scalars())
                    if len(versions) != 1 or versions[0] not in {"0001", SCHEMA_HEAD}:
                        raise AuthorizationError(
                            "schema_unknown", "Unknown migration revision.", status_code=503
                        )
                    expected = set(Base.metadata.tables)
                    if not expected.issubset(names):
                        raise AuthorizationError(
                            "schema_incomplete",
                            "Versioned database is missing required tables.",
                            status_code=503,
                        )
                    _verify_structure(inspector, sync.dialect)

            await connection.run_sync(preflight)
        config = Config()
        config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
        config.set_main_option("sqlalchemy.url", self.url.replace("%", "%%"))
        await asyncio.to_thread(command.upgrade, config, "head")
        await self.check_ready()

    async def check_ready(self) -> None:
        self._ready = False
        async with self.engine.connect() as connection:

            def check(sync):
                inspector = inspect(sync)
                names = set(inspector.get_table_names())
                expected = set(Base.metadata.tables) | {"alembic_version"}
                if names != expected:
                    raise AuthorizationError(
                        "schema_not_ready",
                        "Authorization schema is missing or incompatible; run ordered migrations.",
                        status_code=503,
                    )
                versions = list(sync.execute(text("SELECT version_num FROM alembic_version")).scalars())
                if versions != [SCHEMA_HEAD]:
                    raise AuthorizationError(
                        "schema_not_ready",
                        "Authorization schema requires a supported migration.",
                        status_code=503,
                    )
                _verify_structure(inspector, sync.dialect)
                for table_name, index_name in [
                    ("actions", "ix_actions_pending"),
                    ("delivery_outbox", "ix_outbox_ready"),
                    ("resolution_intents", "ix_resolution_ready"),
                    ("sdk_links", "ix_sdk_action"),
                    ("evidence_pins", "ix_pins_pending"),
                ]:
                    if index_name not in {index["name"] for index in inspector.get_indexes(table_name)}:
                        raise AuthorizationError(
                            "schema_not_ready",
                            "Authorization worker indexes require migration.",
                            status_code=503,
                        )

            await connection.run_sync(check)
        self._ready = True

    async def dispose(self) -> None:
        await self.engine.dispose()
