"""Demonstrate the same guarded operation entry point for non-agent clients."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from continuum_authorization_contracts import (
    ActionEnvelope,
    ClaimRequest,
    ReviewCommand,
    RunLink,
    content_digest,
)

from continuum_authorization.adapters.harness import EffectUncertain, FakeHarnessExecutor, OperationGuard
from continuum_authorization.claims.host import MemoryHost
from continuum_authorization.identity import Principal, ResourceGrant
from continuum_authorization.persistence.database import Database
from continuum_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from continuum_authorization.service import AuthorizationService

ARGUMENT_SCHEMA = {
    "type": "object",
    "description": "Exact isolated operation arguments.",
    "additionalProperties": False,
    "properties": {"value": {"type": "string", "description": "Value to write."}},
    "required": ["value"],
}


async def setup(directory: Path):
    database = Database("sqlite+aiosqlite:///" + str(directory / "authorization.db"), allow_sqlite=True)
    await database.migrate()
    host = MemoryHost(test_mode=True, revisions={("owner:demo", "test", "resource:demo"): "revision:1"})
    service = AuthorizationService(
        database, host=host, cursor_secret=b"offline-harness-cursor-secret-32bytes"
    )
    admin = Principal(
        owner_id="owner:demo", principal_id="admin:demo", role="human", scopes=frozenset({"admin"})
    )
    requester = Principal(
        owner_id=admin.owner_id,
        principal_id="requester:demo",
        role="application",
        scopes=frozenset({"submit", "read"}),
    )
    reviewer = Principal(
        owner_id=admin.owner_id,
        principal_id="reviewer:demo",
        role="human",
        scopes=frozenset({"review", "read"}),
    )
    executor = Principal(
        owner_id=admin.owner_id,
        principal_id="executor:demo",
        role="service",
        scopes=frozenset({"execute", "read"}),
    )
    await service.bootstrap_principal(admin)
    for principal in (requester, reviewer, executor):
        await service.register_principal(admin, principal)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + principal.principal_id,
                principal_id=principal.principal_id,
                operations=principal.scopes,
                action_kinds=frozenset({"resource.update"}),
                target_ids=frozenset({"resource:demo"}),
                environments=frozenset({"test"}),
            ),
        )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:demo",
            rules=(PolicyRule(rule_id="review:demo", effect="review", reason="Exact review required."),),
        ),
    )
    return SimpleNamespace(
        database=database,
        service=service,
        host=host,
        admin=admin,
        requester=requester,
        reviewer=reviewer,
        executor=executor,
    )


async def main():
    with tempfile.TemporaryDirectory(prefix="harness-guard-demo-", dir=Path.cwd()) as temporary:
        demo = await setup(Path(temporary))
        try:
            digest = await demo.service.register_schema(
                demo.admin,
                SchemaRegistration(
                    action_kind="resource.update",
                    version="1",
                    schema_document=ARGUMENT_SCHEMA,
                    description="Reviewed isolated resource update through the shared operation core.",
                ),
            )
            action = ActionEnvelope(
                request_id="harness-action:demo",
                action_kind="resource.update",
                actor=demo.requester.actor,
                run=RunLink(environment_id="environment:demo"),
                target_id="resource:demo",
                target_environment="test",
                expected_target_revision="revision:1",
                payload={"value": "reviewed"},
                payload_schema_sha256=digest,
                policy_revision="policy:demo",
            )
            pending = await demo.service.submit(demo.requester, action, action.request_id)
            await demo.service.decide(
                demo.reviewer,
                action.request_id,
                ReviewCommand(
                    action_sha256=pending.action_sha256,
                    expected_revision=pending.revision,
                    decision="approved",
                    reason="Reviewed the isolated fixture operation.",
                ),
            )
            executor = FakeHarnessExecutor(test_mode=True)
            executor.targets[(demo.requester.owner_id, action.target_environment, action.target_id)] = (
                "revision:1"
            )
            executor.failure = "after"
            guard = OperationGuard(demo.service, executor)
            claim = ClaimRequest(
                execution_id="effect:demo",
                action_sha256=content_digest(action),
                expected_target_revision=action.expected_target_revision,
            )
            try:
                await guard.execute(demo.executor, action.request_id, claim)
            except EffectUncertain:
                pass
            # Looking up an existing effect receipt never starts another effect.
            observed = await guard.inspect(demo.executor, action.request_id, claim.execution_id)
            receipt = await demo.service.get(demo.requester, action.request_id)
            assert executor.effect_count == 1 and receipt.execution_state == "uncertain"
            return {
                "effect_count": executor.effect_count,
                "local_execution_state": receipt.execution_state,
                "host_observation": observed.state,
                "automatic_retry": False,
            }
        finally:
            await demo.database.dispose()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=2))
