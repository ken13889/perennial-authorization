"""Disposable authorization service fixture shared by host adapter tests."""

from dataclasses import dataclass
from datetime import UTC, datetime

from continuum_authorization_contracts import ActionEnvelope, ReviewCommand, RunLink

from continuum_authorization.claims.host import MemoryHost
from continuum_authorization.identity import Principal, ResourceGrant
from continuum_authorization.persistence.database import Database
from continuum_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from continuum_authorization.service import AuthorizationService

ARGUMENT_SCHEMA = {
    "type": "object",
    "description": "Exact test operation arguments.",
    "additionalProperties": False,
    "properties": {"value": {"type": "string", "description": "Exact value to write."}},
    "required": ["value"],
}


@dataclass
class AdapterFixture:
    database: Database
    service: AuthorizationService
    host: MemoryHost
    admin: Principal
    requester: Principal
    reviewer: Principal
    executor: Principal
    schema_digest: str

    def action(self, request_id="action:1"):
        return ActionEnvelope(
            request_id=request_id,
            action_kind="resource.update",
            actor=self.requester.actor,
            run=RunLink(environment_id="sdk:test"),
            target_id="resource:test",
            target_environment="test",
            expected_target_revision="rev:1",
            payload={"value": "reviewed exact value"},
            payload_schema_sha256=self.schema_digest,
            policy_revision="policy:1",
        )

    async def approve(self, request_id):
        receipt = await self.service.get(self.reviewer, request_id)
        return await self.service.decide(
            self.reviewer,
            request_id,
            ReviewCommand(
                action_sha256=receipt.action_sha256,
                expected_revision=receipt.revision,
                decision="approved",
                reason="Reviewed exact operation in an isolated test environment.",
            ),
        )


async def adapter_fixture(directory, *, clock=lambda: datetime.now(UTC)) -> AdapterFixture:
    database = Database("sqlite+aiosqlite:///" + str(directory / "authorization.db"), allow_sqlite=True)
    await database.migrate()
    host = MemoryHost(test_mode=True, revisions={("owner:test", "test", "resource:test"): "rev:1"})
    service = AuthorizationService(
        database, host=host, clock=clock, cursor_secret=b"adapter-test-cursor-secret-32bytes"
    )
    admin = Principal(
        owner_id="owner:test", principal_id="admin:test", role="human", scopes=frozenset({"admin"})
    )
    requester = Principal(
        owner_id=admin.owner_id,
        principal_id="requester:test",
        role="application",
        scopes=frozenset({"submit", "read", "cancel"}),
    )
    reviewer = Principal(
        owner_id=admin.owner_id,
        principal_id="reviewer:test",
        role="human",
        scopes=frozenset({"review", "read"}),
    )
    executor = Principal(
        owner_id=admin.owner_id,
        principal_id="executor:test",
        role="service",
        scopes=frozenset({"execute", "read"}),
    )
    await service.bootstrap_principal(admin)
    for principal in [requester, reviewer, executor]:
        await service.register_principal(admin, principal)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + principal.principal_id,
                principal_id=principal.principal_id,
                operations=principal.scopes,
                action_kinds=frozenset({"resource.update", "tool.dispatch"}),
                target_ids=frozenset({"resource:test"}),
                environments=frozenset({"test"}),
            ),
        )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:1",
            rules=(
                PolicyRule(
                    rule_id="review:test", effect="review", reason="Test effects require an exact review."
                ),
            ),
        ),
    )
    schema_digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="resource.update",
            version="1",
            schema_document=ARGUMENT_SCHEMA,
            description="Apply an exact update to an isolated test resource.",
        ),
    )
    return AdapterFixture(database, service, host, admin, requester, reviewer, executor, schema_digest)
