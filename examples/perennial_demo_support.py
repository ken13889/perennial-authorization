"""Disposable offline setup shared by the Perennial integration examples."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from perennial_authorization_contracts import ReviewCommand

from perennial_authorization.adapters.perennial import PerennialBridge, SDKProfile, ToolBinding
from perennial_authorization.claims.host import MemoryHost
from perennial_authorization.identity import Principal, ResourceGrant
from perennial_authorization.persistence.database import Database
from perennial_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from perennial_authorization.service import AuthorizationService

ARGUMENT_SCHEMA = {
    "type": "object",
    "description": "The exact value in the offline example.",
    "additionalProperties": False,
    "required": ["value"],
    "properties": {"value": {"type": "string", "description": "Value reviewed by the human."}},
}


@dataclass
class Demo:
    database: Database
    service: AuthorizationService
    host: MemoryHost
    admin: Principal
    requester: Principal
    reviewer: Principal
    executor: Principal
    profile: SDKProfile
    binding: ToolBinding

    def bridge(self, **kwargs):
        return PerennialBridge(self.service, self.profile, [self.binding], **kwargs)

    async def approve_pending(self):
        page = await self.service.pending(self.reviewer)
        for pending in page.items:
            # In a real deployment the configured authenticated reviewer API/CLI
            # performs this call. This demonstration uses provisioned test identities.
            await self.service.decide(
                self.reviewer,
                pending.request_id,
                ReviewCommand(
                    action_sha256=pending.action_sha256,
                    expected_revision=pending.revision,
                    decision="approved",
                    reason="Reviewed the exact isolated demo action.",
                ),
            )
        return page.items

    async def restart_authorization(self, directory: Path):
        await self.database.dispose()
        self.database = Database(
            "sqlite+aiosqlite:///" + str(directory / "authorization.db"), allow_sqlite=True
        )
        await self.database.check_ready()
        self.service = AuthorizationService(
            self.database, host=self.host, cursor_secret=b"offline-demo-cursor-secret-32bytes"
        )


async def setup(directory: Path) -> Demo:
    database = Database("sqlite+aiosqlite:///" + str(directory / "authorization.db"), allow_sqlite=True)
    await database.migrate()
    host = MemoryHost(test_mode=True, revisions={("owner:demo", "test", "resource:demo"): "revision:1"})
    service = AuthorizationService(database, host=host, cursor_secret=b"offline-demo-cursor-secret-32bytes")
    admin = Principal(
        owner_id="owner:demo", principal_id="admin:demo", role="human", scopes=frozenset({"admin"})
    )
    requester = Principal(
        owner_id=admin.owner_id,
        principal_id="application:demo",
        role="application",
        scopes=frozenset({"submit", "read", "cancel"}),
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
    for identity in (requester, reviewer, executor):
        await service.register_principal(admin, identity)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + identity.principal_id,
                principal_id=identity.principal_id,
                operations=identity.scopes,
                action_kinds=frozenset({"tool.dispatch", "resource.update"}),
                target_ids=frozenset({"resource:demo"}),
                environments=frozenset({"test"}),
            ),
        )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:demo",
            rules=(
                PolicyRule(
                    rule_id="review:demo", effect="review", reason="All isolated demo effects require review."
                ),
            ),
        ),
    )
    profile = SDKProfile(
        environment_id="environment:demo", partition="authorization:demo:v1", profile_revision="demo:v1"
    )
    binding = ToolBinding(
        name="write_value",
        implementation_sha256="a" * 64,
        arguments_schema=ARGUMENT_SCHEMA,
        target_id="resource:demo",
        target_environment="test",
        expected_target_revision="revision:1",
        policy_revision="policy:demo",
        requester=requester,
        executor=executor,
    )
    await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="write:v1",
            schema_document=binding.payload_schema,
            description="Exact approved call to an isolated demonstration function.",
        ),
    )
    return Demo(database, service, host, admin, requester, reviewer, executor, profile, binding)
