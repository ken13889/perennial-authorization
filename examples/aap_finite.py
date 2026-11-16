"""Offline AAP finite-review/consume demonstration against an explicit mock.

Run from the source checkout: ``python examples/aap_finite.py``.
No credentials, external services, real notifications or real effects are used.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import httpx
from continuum_authorization_contracts import (
    ActionEnvelope,
    Actor,
    ClaimRequest,
    OperationContext,
    RunLink,
    content_digest,
)

from continuum_authorization.persistence.database import Database
from continuum_authorization.providers import AAPBinding, AAPClient, AAPProvider, ProviderJournal


async def main() -> None:
    now = datetime.now(UTC)
    upstream_id = UUID("7ab8c8ec-7b2d-4fd6-9b52-752f9515eb71")
    instance_id = UUID("b29a43a7-1949-4b9f-9d61-b7ae66f85d31")
    remote: dict = {}

    def timestamp(value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")

    async def fixture(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/v1/requests":
            remote.update(json.loads(request.content))
            remote.update(
                id=str(upstream_id),
                status="pending",
                created_at=timestamp(now),
                deadline_at=timestamp(now + timedelta(minutes=5)),
            )
        elif request.url.path.endswith("/consume"):
            assert request.content == b""
            remote["consumption"] = {"consumed_at": timestamp(datetime.now(UTC))}
        elif request.method != "GET":
            raise AssertionError("Unexpected fixture operation")
        return httpx.Response(200, json=remote)

    action = ActionEnvelope(
        request_id="example:aap:one",
        action_kind="demo.operation",
        actor=Actor(owner_id="demo-owner", principal_id="demo-service", role="service"),
        run=RunLink(environment_id="disposable-fixture"),
        target_id="demo-resource",
        target_environment="test",
        payload={"message": "Review this exact action"},
        payload_schema_sha256="a" * 64,
        policy_revision="demo-policy:1",
        review_deadline=now + timedelta(minutes=5),
    )
    context = OperationContext(
        operation_id=action.request_id, idempotency_key="demo:submit", actor=action.actor, run=action.run
    )
    with TemporaryDirectory(prefix="continuum-aap-example-") as directory:
        database = Database(f"sqlite+aiosqlite:///{Path(directory) / 'authorization.db'}", allow_sqlite=True)
        await database.migrate()
        async with httpx.AsyncClient(transport=httpx.MockTransport(fixture)) as transport:
            provider = AAPProvider(
                AAPBinding(action.actor.owner_id, "withhuman-fixture", instance_id),
                AAPClient("https://offline-aap.example", "disposable-fixture-token", client=transport),
                ProviderJournal(database),
            )
            print("Submitted:", (await provider.submit(context, action)).state)
            remote.update(
                status="approved",
                decision={
                    "status": "approved",
                    "decided_at": timestamp(datetime.now(UTC)),
                    "expires_at": timestamp(now + timedelta(minutes=2)),
                },
            )
            print("Polled:", (await provider.fetch(context, action.request_id)).state)
            claim = await provider.prepare_execution(
                context, ClaimRequest(execution_id="demo:effect:one", action_sha256=content_digest(action))
            )
            await provider.assert_start_allowed(context, action.request_id, claim.execution_id)
            print("Consumed:", claim.state)
            print(
                "No host effect was executed. A production integration additionally requires the core claim and host guard."
            )
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
