"""Live PostgreSQL gates, opt-in against an explicitly disposable test server.

Set AUTH_TEST_POSTGRES_URL=postgresql+psycopg://... . Each test creates and drops
only its own randomly named schema, never an application's existing schema.
"""

from __future__ import annotations

import asyncio
import os
from uuid import uuid4

import pytest
import pytest_asyncio
from continuum_authorization_contracts import (
    ActionEnvelope,
    ClaimRequest,
    ReviewCommand,
    RunLink,
    content_digest,
)
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from continuum_authorization.claims import MemoryHost
from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal, ResourceGrant
from continuum_authorization.persistence import Database
from continuum_authorization.persistence.models import FeedEntry, OwnerState
from continuum_authorization.policies import PolicyDefinition, PolicyRule, SchemaRegistration
from continuum_authorization.service import AuthorizationService

pytestmark = pytest.mark.postgres


@pytest_asyncio.fixture
async def pg_database():
    endpoint = os.environ.get("AUTH_TEST_POSTGRES_URL")
    if not endpoint:
        pytest.skip(
            "AUTH_TEST_POSTGRES_URL is not set; live PostgreSQL requires an explicitly disposable server"
        )
    if not endpoint.startswith("postgresql+psycopg://"):
        pytest.fail("AUTH_TEST_POSTGRES_URL must use postgresql+psycopg")
    schema = "authorization_test_" + uuid4().hex
    administration = create_async_engine(endpoint)
    async with administration.begin() as connection:
        await connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    url = make_url(endpoint).update_query_dict({"options": "-csearch_path=" + schema})
    database = Database(url.render_as_string(hide_password=False))
    try:
        await database.migrate()
        yield database
    finally:
        await database.dispose()
        async with administration.begin() as connection:
            await connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await administration.dispose()


@pytest.mark.asyncio
async def test_postgres_decision_and_claim_races(pg_database):
    host = MemoryHost(test_mode=True, revisions={("owner:test", "production", "target:test"): "revision:1"})
    service = AuthorizationService(pg_database, host=host, cursor_secret=b"postgres test cursor secret " * 2)
    admin = Principal(
        owner_id="owner:test", principal_id="admin:test", role="human", scopes={"admin", "read"}
    )
    caller = Principal(
        owner_id="owner:test", principal_id="caller:test", role="application", scopes={"submit", "read"}
    )
    reviewer = Principal(
        owner_id="owner:test", principal_id="reviewer:test", role="human", scopes={"review", "read"}
    )
    executor = Principal(
        owner_id="owner:test", principal_id="executor:test", role="service", scopes={"execute", "read"}
    )
    await service.bootstrap_principal(admin)
    for identity in (caller, reviewer, executor):
        await service.register_principal(admin, identity)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + identity.principal_id,
                principal_id=identity.principal_id,
                operations=identity.scopes,
                action_kinds={"test.operation"},
                target_ids={"target:test"},
                environments={"production"},
            ),
        )
    digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="test.operation",
            version="1",
            description="A guarded test operation.",
            schema_document={
                "type": "object",
                "additionalProperties": False,
                "properties": {"count": {"type": "integer", "description": "Exact operation count."}},
                "required": ["count"],
            },
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:1",
            rules=(
                PolicyRule(rule_id="review", effect="review", reason="A real PostgreSQL concurrency test."),
            ),
        ),
    )
    action = ActionEnvelope(
        request_id="request:1",
        action_kind="test.operation",
        actor=caller.actor,
        run=RunLink(environment_id="test:postgres"),
        target_id="target:test",
        target_environment="production",
        expected_target_revision="revision:1",
        payload={"count": 1},
        payload_schema_sha256=digest,
        policy_revision="policy:1",
    )
    receipts = await asyncio.gather(*(service.submit(caller, action, "key:1") for _ in range(12)))
    assert all(receipt == receipts[0] for receipt in receipts)
    commands = [
        ReviewCommand(
            action_sha256=content_digest(action),
            expected_revision=1,
            decision="approved",
            reason="Exact concurrent approval.",
        )
        for _ in range(8)
    ]
    approved = await asyncio.gather(
        *(service.decide(reviewer, action.request_id, command) for command in commands)
    )
    assert all(receipt.decision == approved[0].decision for receipt in approved)
    attempts = [
        ClaimRequest(
            execution_id=f"execution:{index}",
            action_sha256=content_digest(action),
            expected_target_revision="revision:1",
        )
        for index in range(12)
    ]
    outcomes = await asyncio.gather(
        *(service.claim(executor, action.request_id, attempt) for attempt in attempts), return_exceptions=True
    )
    assert sum(not isinstance(result, Exception) for result in outcomes) == 1
    assert all(
        not isinstance(result, Exception) or isinstance(result, AuthorizationError) for result in outcomes
    )
    assert len((await service.feed(caller)).decisions) == 1


@pytest.mark.asyncio
async def test_postgres_feed_frontier_waits_for_slow_transaction_and_rollback(pg_database):
    """No committed later sequence can leap over an earlier uncommitted decision."""
    async with pg_database.transaction("owner:feed"):
        pass
    entered = asyncio.Event()
    release = asyncio.Event()
    second_entered = asyncio.Event()

    async def publish_slow():
        async with pg_database.transaction("owner:feed") as session:
            owner = await session.get(OwnerState, "owner:feed")
            owner.next_sequence += 1
            session.add(
                FeedEntry(
                    owner_id="owner:feed",
                    sequence=owner.next_sequence,
                    decision_id="decision:slow",
                    request_id="request:slow",
                    body={"marker": "slow"},
                )
            )
            await session.flush()
            entered.set()
            await release.wait()

    async def publish_later():
        await entered.wait()
        async with pg_database.transaction("owner:feed") as session:
            second_entered.set()
            owner = await session.get(OwnerState, "owner:feed")
            owner.next_sequence += 1
            session.add(
                FeedEntry(
                    owner_id="owner:feed",
                    sequence=owner.next_sequence,
                    decision_id="decision:later",
                    request_id="request:later",
                    body={"marker": "later"},
                )
            )

    slow = asyncio.create_task(publish_slow())
    later = asyncio.create_task(publish_later())
    await entered.wait()
    try:
        await asyncio.wait_for(second_entered.wait(), timeout=0.15)
        pytest.fail("A later publication passed the uncommitted owner frontier")
    except TimeoutError:
        pass
    async with pg_database.sessions() as session:
        assert not (await session.scalars(select(FeedEntry))).all()
    release.set()
    await asyncio.gather(slow, later)
    try:
        async with pg_database.transaction("owner:feed") as session:
            owner = await session.get(OwnerState, "owner:feed")
            owner.next_sequence += 1
            raise RuntimeError("crash before commit")
    except RuntimeError:
        pass
    async with pg_database.sessions() as session:
        entries = (await session.scalars(select(FeedEntry).order_by(FeedEntry.sequence))).all()
        assert [(entry.sequence, entry.body["marker"]) for entry in entries] == [(1, "slow"), (2, "later")]
        assert (await session.get(OwnerState, "owner:feed")).next_sequence == 2
