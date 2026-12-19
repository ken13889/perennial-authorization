"""Durable host and conformance-lane fixtures for the 2026-11-16 review pass.

These fixtures intentionally do not subclass the in-memory test host for evidence
reads. ``DurableArtifactHost`` reads exact bytes from an on-disk artifact store and
performs the owner/principal/action-membership checks required of a real trusted
host. The lane builders provision explicit identities so the cross-project
contracts can be exercised without importing a sibling repository or a peer's
tests.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from pathlib import Path

from perennial_authorization_contracts import ActionEnvelope, ArtifactRef, RunLink

from perennial_authorization.api.auth import DatabaseTokenBackend
from perennial_authorization.claims.host import MemoryHost
from perennial_authorization.errors import AuthorizationError, forbidden
from perennial_authorization.identity import Principal, ResourceGrant
from perennial_authorization.persistence.database import Database
from perennial_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from perennial_authorization.service import AuthorizationService

EVIDENCE_SCHEMA = {
    "type": "object",
    "description": "Exact conformance-lane operation arguments.",
    "additionalProperties": False,
    "properties": {"value": {"type": "integer", "description": "Exact value to execute."}},
    "required": ["value"],
}


class DurableArtifactHost:
    """File-backed trusted host used to prove the real evidence-reader contract.

    The host is deliberately not a ``MemoryHost``: evidence is persisted under a
    temporary directory so a reader cannot accidentally succeed against an empty
    in-process map. Authorization is evaluated at read time against the current
    caller, the owning action and the exact bound artifact.
    """

    def __init__(
        self, root: Path, *, revisions: dict[tuple[str, str, str], str | None]
    ) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.revisions = revisions
        self.allowed: set[tuple[str, str]] = set()
        self.pins: set[tuple[str, str, str]] = set()
        self.released: set[tuple[str, str]] = set()
        self.reads = 0
        self.read_started: asyncio.Event | None = None
        self.read_release: asyncio.Event | None = None

    # -- provisioning -----------------------------------------------------
    def allow(self, principal: Principal) -> None:
        self.allowed.add((principal.owner_id, principal.principal_id))

    def _path(self, owner_id: str, artifact_id: str) -> Path:
        name = hashlib.sha256(f"{owner_id}\x00{artifact_id}".encode()).hexdigest()
        return self.root / name

    def store(self, owner_id: str, artifact_id: str, body: bytes) -> None:
        self._path(owner_id, artifact_id).write_bytes(body)

    def remove(self, owner_id: str, artifact_id: str) -> None:
        try:
            self._path(owner_id, artifact_id).unlink()
        except FileNotFoundError:
            pass

    def _bytes(self, action: ActionEnvelope, artifact: ArtifactRef) -> bytes:
        path = self._path(action.actor.owner_id, artifact.artifact_id)
        if not path.is_file():
            raise AuthorizationError(
                "evidence_unavailable", "The exact host evidence is unavailable.", status_code=409
            )
        return path.read_bytes()

    # -- HostChecks -------------------------------------------------------
    async def current_revision(self, action: ActionEnvelope) -> str | None:
        key = (action.actor.owner_id, action.target_environment, action.target_id)
        if key not in self.revisions:
            raise AuthorizationError(
                "target_unknown", "Target is not registered with the trusted host.", status_code=409
            )
        return self.revisions[key]

    async def verify_evidence(self, action: ActionEnvelope) -> None:
        for ref in action.evidence:
            body = self._bytes(action, ref)
            if len(body) != ref.byte_size or hashlib.sha256(body).hexdigest() != ref.sha256:
                raise AuthorizationError(
                    "evidence_gap", "Required exact evidence is unavailable or changed.", status_code=409
                )

    async def pin_evidence(self, action: ActionEnvelope) -> None:
        if (action.actor.owner_id, action.request_id) in self.released:
            raise AuthorizationError(
                "evidence_released", "A released action cannot reacquire evidence pins.", status_code=409
            )
        await self.verify_evidence(action)
        for ref in action.evidence:
            self.pins.add((action.actor.owner_id, action.request_id, ref.artifact_id))

    async def release_evidence(self, action: ActionEnvelope) -> None:
        self.released.add((action.actor.owner_id, action.request_id))
        self.pins = {
            pin for pin in self.pins if pin[:2] != (action.actor.owner_id, action.request_id)
        }

    async def check_permission(
        self, principal: Principal, action: ActionEnvelope, operation: str
    ) -> None:
        if (
            principal.disabled
            or principal.owner_id != action.actor.owner_id
            or (principal.owner_id, principal.principal_id) not in self.allowed
        ):
            raise forbidden(
                "The trusted host does not permit this principal to inspect the action evidence."
            )

    # -- EvidenceReader ---------------------------------------------------
    async def read_evidence(
        self, principal: Principal, action: ActionEnvelope, artifact: ArtifactRef, *, max_bytes: int
    ) -> bytes:
        await self.check_permission(principal, action, "read")
        if not any(ref.artifact_id == artifact.artifact_id for ref in action.evidence):
            raise AuthorizationError(
                "not_found", "Evidence is not bound to this action.", status_code=404
            )
        self.reads += 1
        if self.read_started is not None:
            self.read_started.set()
        if self.read_release is not None:
            await self.read_release.wait()
        body = self._bytes(action, artifact)
        if len(body) > max_bytes:
            raise AuthorizationError(
                "evidence_too_large",
                "The host read exceeded the bounded inline-review limit.",
                status_code=422,
            )
        return body


@dataclass
class EvidenceLane:
    directory: Path
    database: Database
    host: DurableArtifactHost
    service: AuthorizationService
    backend: DatabaseTokenBackend
    tokens: dict[str, str]
    admin: Principal
    requester: Principal
    reviewer: Principal
    executor: Principal
    schema_digest: str
    body: bytes
    artifact: ArtifactRef

    def action(
        self,
        request_id: str = "evidence:1",
        *,
        artifact: ArtifactRef | None = None,
        payload: dict | None = None,
    ) -> ActionEnvelope:
        return ActionEnvelope(
            request_id=request_id,
            action_kind="tool.dispatch",
            actor=self.requester.actor,
            run=RunLink(environment_id="evidence:run"),
            target_id="target:local",
            target_environment="local-testing",
            expected_target_revision="rev:1",
            payload=payload or {"value": 1},
            payload_schema_sha256=self.schema_digest,
            evidence=(artifact or self.artifact,),
            policy_revision="policy:evidence",
        )


async def build_evidence_lane(directory: Path) -> EvidenceLane:
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    database = Database(f"sqlite+aiosqlite:///{directory / 'authorization.db'}", allow_sqlite=True)
    await database.migrate()
    owner = "owner:evidence"
    host = DurableArtifactHost(
        directory / "artifacts",
        revisions={(owner, "local-testing", "target:local"): "rev:1"},
    )
    service = AuthorizationService(
        database, host=host, cursor_secret=b"evidence-conformance-cursor-32bytes!"
    )
    admin = Principal(
        owner_id=owner, principal_id="admin:evidence", role="human", scopes={"admin", "read"}
    )
    requester = Principal(
        owner_id=owner,
        principal_id="requester:evidence",
        role="application",
        scopes={"submit", "read", "cancel"},
    )
    reviewer = Principal(
        owner_id=owner, principal_id="reviewer:evidence", role="human", scopes={"read", "review"}
    )
    executor = Principal(
        owner_id=owner, principal_id="executor:evidence", role="service", scopes={"execute", "read"}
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
                action_kinds={"tool.dispatch"},
                target_ids={"target:local"},
                environments={"local-testing"},
            ),
        )
    for principal in (admin, requester, reviewer, executor):
        host.allow(principal)
    schema_digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="1",
            description="Conformance-lane evidence reader operation.",
            schema_document=EVIDENCE_SCHEMA,
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:evidence",
            rules=(
                PolicyRule(
                    rule_id="review:evidence",
                    effect="review",
                    reason="The exact bound evidence must be inspected before execution.",
                ),
            ),
        ),
    )
    body = b'{"suite":"conformance","passed":true,"candidate":"release-2"}'
    host.store(owner, "artifact:report", body)
    artifact = ArtifactRef(
        artifact_id="artifact:report",
        sha256=hashlib.sha256(body).hexdigest(),
        media_type="application/json",
        byte_size=len(body),
    )
    backend = DatabaseTokenBackend(service)
    tokens: dict[str, str] = {}
    for name, principal, kind in (
        ("admin", admin, "admin"),
        ("requester", requester, "service"),
        ("reviewer", reviewer, "reviewer"),
        ("executor", executor, "executor"),
    ):
        _, token = await backend.issue(admin, principal.principal_id, kind)
        tokens[name] = token
    return EvidenceLane(
        directory=directory,
        database=database,
        host=host,
        service=service,
        backend=backend,
        tokens=tokens,
        admin=admin,
        requester=requester,
        reviewer=reviewer,
        executor=executor,
        schema_digest=schema_digest,
        body=body,
        artifact=artifact,
    )


@dataclass
class IdentityLane:
    directory: Path
    database: Database
    host: MemoryHost
    service: AuthorizationService
    backend: DatabaseTokenBackend
    tokens: dict[str, str]
    admin: Principal
    requester: Principal
    human: Principal
    simulated: Principal
    executor: Principal
    schema_digest: str
    simulated_grant: ResourceGrant
    human_grant: ResourceGrant

    def local_action(self, request_id: str = "identity:local:1") -> ActionEnvelope:
        return ActionEnvelope(
            request_id=request_id,
            action_kind="tool.dispatch",
            actor=self.requester.actor,
            run=RunLink(environment_id="identity:run"),
            target_id="target:local",
            target_environment="local-testing",
            expected_target_revision="rev:local",
            payload={"value": 1},
            payload_schema_sha256=self.schema_digest,
            policy_revision="policy:lanes",
        )

    def production_action(self, request_id: str = "identity:prod:1") -> ActionEnvelope:
        return ActionEnvelope(
            request_id=request_id,
            action_kind="tool.dispatch",
            actor=self.requester.actor,
            run=RunLink(environment_id="identity:run"),
            target_id="target:prod",
            target_environment="production",
            expected_target_revision="rev:prod",
            payload={"value": 2},
            payload_schema_sha256=self.schema_digest,
            policy_revision="policy:lanes",
        )


async def build_identity_lane(directory: Path) -> IdentityLane:
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    database = Database(f"sqlite+aiosqlite:///{directory / 'authorization.db'}", allow_sqlite=True)
    await database.migrate()
    owner = "owner:identity"
    host = MemoryHost(
        test_mode=True,
        revisions={
            (owner, "local-testing", "target:local"): "rev:local",
            (owner, "production", "target:prod"): "rev:prod",
        },
    )
    service = AuthorizationService(
        database, host=host, cursor_secret=b"identity-conformance-cursor-32bytes"
    )
    admin = Principal(
        owner_id=owner, principal_id="admin:identity", role="human", scopes={"admin", "read"}
    )
    requester = Principal(
        owner_id=owner,
        principal_id="requester:identity",
        role="application",
        scopes={"submit", "read", "cancel"},
    )
    human = Principal(
        owner_id=owner, principal_id="human:identity", role="human", scopes={"read", "review"}
    )
    simulated = Principal(
        owner_id=owner,
        principal_id="simulation:reviewer",
        role="service",
        scopes={"read", "review"},
    )
    executor = Principal(
        owner_id=owner, principal_id="executor:identity", role="service", scopes={"execute", "read"}
    )
    await service.bootstrap_principal(admin)
    for principal in (requester, human, simulated, executor):
        await service.register_principal(admin, principal)
    await service.set_grant(
        admin,
        ResourceGrant(
            grant_id="grant:requester",
            principal_id=requester.principal_id,
            operations={"submit", "read", "cancel"},
            action_kinds={"tool.dispatch"},
            target_ids={"target:local", "target:prod"},
            environments={"local-testing", "production"},
        ),
    )
    human_grant = ResourceGrant(
        grant_id="grant:human",
        principal_id=human.principal_id,
        operations={"read", "review"},
        action_kinds={"tool.dispatch"},
        target_ids={"target:local", "target:prod"},
        environments={"local-testing", "production"},
    )
    await service.set_grant(admin, human_grant)
    simulated_grant = ResourceGrant(
        grant_id="grant:simulated",
        principal_id=simulated.principal_id,
        operations={"read", "review"},
        action_kinds={"tool.dispatch"},
        target_ids={"target:local"},
        environments={"local-testing"},
    )
    await service.set_grant(admin, simulated_grant)
    await service.set_grant(
        admin,
        ResourceGrant(
            grant_id="grant:executor",
            principal_id=executor.principal_id,
            operations={"execute", "read"},
            action_kinds={"tool.dispatch"},
            target_ids={"target:local", "target:prod"},
            environments={"local-testing", "production"},
        ),
    )
    # The browser human remains a separate identity but is also a current member of
    # the local self-test group; only the simulation principal is local-testing-only.
    await service.set_reviewer_group(
        admin, "self_test_reviewers", [simulated.principal_id, human.principal_id]
    )
    await service.set_reviewer_group(admin, "human_reviewers", [human.principal_id])
    schema_digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="1",
            description="Identity conformance-lane operation.",
            schema_document=EVIDENCE_SCHEMA,
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:lanes",
            rules=(
                PolicyRule(
                    rule_id="review:local-testing",
                    effect="review",
                    reason="Local testing is reviewed by the dedicated self-test principal.",
                    environments=("local-testing",),
                    reviewer_group="self_test_reviewers",
                ),
                PolicyRule(
                    rule_id="review:production",
                    effect="review",
                    reason="Production requires the distinct human reviewer identity.",
                    environments=("production",),
                    reviewer_group="human_reviewers",
                ),
            ),
        ),
    )
    backend = DatabaseTokenBackend(service)
    tokens: dict[str, str] = {}
    for name, principal, kind in (
        ("admin", admin, "admin"),
        ("requester", requester, "service"),
        ("human", human, "reviewer"),
        ("simulated", simulated, "reviewer"),
        ("executor", executor, "executor"),
    ):
        _, token = await backend.issue(admin, principal.principal_id, kind)
        tokens[name] = token
    return IdentityLane(
        directory=directory,
        database=database,
        host=host,
        service=service,
        backend=backend,
        tokens=tokens,
        admin=admin,
        requester=requester,
        human=human,
        simulated=simulated,
        executor=executor,
        schema_digest=schema_digest,
        simulated_grant=simulated_grant,
        human_grant=human_grant,
    )


@dataclass
class SharedLane:
    directory: Path
    database: Database
    host: MemoryHost
    service: AuthorizationService
    owners: dict[str, dict[str, object]]


async def build_shared_lane(directory: Path) -> SharedLane:
    """One shared authorization database with two independently owned tenants."""

    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    database = Database(f"sqlite+aiosqlite:///{directory / 'authorization.db'}", allow_sqlite=True)
    await database.migrate()
    host = MemoryHost(
        test_mode=True,
        revisions={
            ("owner:alpha", "local-testing", "target:alpha"): "rev:alpha",
            ("owner:beta", "local-testing", "target:beta"): "rev:beta",
        },
    )
    service = AuthorizationService(
        database, host=host, cursor_secret=b"shared-idempotency-cursor-32bytes!"
    )
    owners: dict[str, dict[str, object]] = {}
    for label, owner, target, revision in (
        ("alpha", "owner:alpha", "target:alpha", "rev:alpha"),
        ("beta", "owner:beta", "target:beta", "rev:beta"),
    ):
        admin = Principal(
            owner_id=owner, principal_id=f"admin:{label}", role="human", scopes={"admin", "read"}
        )
        requester = Principal(
            owner_id=owner,
            principal_id=f"requester:{label}",
            role="application",
            scopes={"submit", "read", "cancel"},
        )
        await service.bootstrap_principal(admin)
        await service.register_principal(admin, requester)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id=f"grant:{label}",
                principal_id=requester.principal_id,
                operations={"submit", "read", "cancel"},
                action_kinds={"run.action"},
                target_ids={target},
                environments={"local-testing"},
            ),
        )
        schema_digest = await service.register_schema(
            admin,
            SchemaRegistration(
                action_kind="run.action",
                version="1",
                description="Shared-service run submission operation.",
                schema_document=EVIDENCE_SCHEMA,
            ),
        )
        await service.register_policy(
            admin,
            PolicyDefinition(
                revision=f"policy:{label}",
                rules=(
                    PolicyRule(
                        rule_id=f"review:{label}",
                        effect="review",
                        reason="Each run generation requires an exact review.",
                    ),
                ),
            ),
        )
        owners[label] = {
            "admin": admin,
            "requester": requester,
            "target": target,
            "revision": revision,
            "schema_digest": schema_digest,
            "policy_revision": f"policy:{label}",
        }
    return SharedLane(directory=directory, database=database, host=host, service=service, owners=owners)


def artifact(body: bytes, artifact_id: str) -> ArtifactRef:
    return ArtifactRef(
        artifact_id=artifact_id,
        sha256=hashlib.sha256(body).hexdigest(),
        media_type="application/json",
        byte_size=len(body),
    )

