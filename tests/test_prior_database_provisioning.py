"""R6 acceptance: recognized prior databases can gain current identities additively.

The recheck found that a retained local database only contained the historical human
reviewer, so the app's current review path failed with ``principal_disabled``. The core
service behavior is intentionally additive: a trusted provisioning migration may register
new principals, grants and groups, while every historical principal, action, request ID
and immutable decision keeps its exact stored bytes.

This module proves that contract through the public service API on one durable database
that is closed and reopened between the "prior deployment" and the "provisioned" phases.
It does not import another repository and does not reset or rename durable rows.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
import pytest_asyncio
from host_fixtures import EVIDENCE_SCHEMA
from perennial_authorization_contracts import (
    ActionEnvelope,
    ReviewCommand,
    RunLink,
    canonical_bytes,
)
from sqlalchemy import func, select

from perennial_authorization.api.auth import DatabaseTokenBackend
from perennial_authorization.claims.host import MemoryHost
from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal, ResourceGrant
from perennial_authorization.persistence.database import Database
from perennial_authorization.persistence.models import AuditLog, Decision, PrincipalRecord
from perennial_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from perennial_authorization.service import AuthorizationService

OWNER = "owner:prior"


def _principals(disabled: bool = False) -> dict[str, Principal]:
    return {
        "admin": Principal(
            owner_id=OWNER, principal_id="admin:prior", role="human", scopes={"admin", "read"}
        ),
        "legacy_human": Principal(
            owner_id=OWNER,
            principal_id="human:legacy",
            role="human",
            scopes={"read", "review"},
            disabled=disabled,
        ),
        "requester": Principal(
            owner_id=OWNER,
            principal_id="requester:prior",
            role="application",
            scopes={"submit", "read", "cancel"},
        ),
        "current_human": Principal(
            owner_id=OWNER,
            principal_id="human:current",
            role="human",
            scopes={"read", "review"},
            groups={"human_reviewers"},
        ),
        "self_test": Principal(
            owner_id=OWNER,
            principal_id="simulation:reviewer",
            role="service",
            scopes={"read", "review"},
            groups={"self_test_reviewers"},
        ),
    }


def _action(digest: str, request_id: str, value: int = 1) -> ActionEnvelope:
    return ActionEnvelope(
        request_id=request_id,
        action_kind="tool.dispatch",
        actor=_principals()["requester"].actor,
        run=RunLink(environment_id="prior:run"),
        target_id="target:local",
        target_environment="local-testing",
        expected_target_revision="rev:1",
        payload={"value": value},
        payload_schema_sha256=digest,
        policy_revision="policy:prior",
    )


def _service(database: Database) -> AuthorizationService:
    return AuthorizationService(
        database,
        host=MemoryHost(
            test_mode=True, revisions={(OWNER, "local-testing", "target:local"): "rev:1"}
        ),
        cursor_secret=b"prior-database-provisioning-cursor!",
        clock=lambda: datetime(2026, 11, 16, 12, 0, tzinfo=UTC),
    )


async def _provision_schema_and_policy(service, admin):
    digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="1",
            description="Prior-deployment compatibility operation.",
            schema_document=EVIDENCE_SCHEMA,
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:prior",
            rules=(
                PolicyRule(
                    rule_id="review:prior",
                    effect="review",
                    reason="Every exact action requires review.",
                ),
            ),
        ),
    )
    return digest


@pytest_asyncio.fixture
async def prior_database(tmp_path):
    directory = tmp_path / "prior"
    directory.mkdir(parents=True, exist_ok=True)
    url = f"sqlite+aiosqlite:///{directory / 'authorization.db'}"
    database = Database(url, allow_sqlite=True)
    await database.migrate()
    service = _service(database)
    principals = _principals()
    admin = principals["admin"]
    await service.bootstrap_principal(admin)
    for name in ("legacy_human", "requester"):
        await service.register_principal(admin, principals[name])
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + principals[name].principal_id,
                principal_id=principals[name].principal_id,
                operations=principals[name].scopes,
                action_kinds={"tool.dispatch"},
                target_ids={"target:local"},
                environments={"local-testing"},
            ),
        )
    digest = await _provision_schema_and_policy(service, admin)

    pending = await service.submit(
        principals["requester"], _action(digest, "prior:action:1"), "prior:action:1"
    )
    decided = await service.decide(
        principals["legacy_human"],
        "prior:action:1",
        ReviewCommand(
            action_sha256=pending.action_sha256,
            expected_revision=pending.revision,
            decision="approved",
            reason="Historical review by the retained legacy human identity.",
        ),
    )
    async with database.sessions() as session:
        stored_decision = await session.get(Decision, (OWNER, "prior:action:1"))
        decision_body = dict(stored_decision.body)
        decision_digest = stored_decision.sha256
        decision_id = stored_decision.decision_id
        stored_action = canonical_bytes(
            (await service.detail(principals["legacy_human"], "prior:action:1")).action
        )
    await database.dispose()
    yield {
        "directory": directory,
        "url": url,
        "schema_digest": digest,
        "receipt": decided,
        "decision_body": decision_body,
        "decision_digest": decision_digest,
        "decision_id": decision_id,
        "action_bytes": stored_action,
    }


async def test_prior_database_keeps_history_when_current_identities_are_added(prior_database):
    fixture = prior_database
    database = Database(fixture["url"], allow_sqlite=True)
    await database.migrate()
    service = _service(database)
    principals = _principals()
    admin = principals["admin"]

    # The trusted application provisioning step is additive: it registers the current
    # human and dedicated self-test principals and their scoped grants/groups.
    for name in ("current_human", "self_test"):
        await service.register_principal(admin, principals[name])
        grant = ResourceGrant(
            grant_id="grant:" + principals[name].principal_id,
            principal_id=principals[name].principal_id,
            operations=principals[name].scopes,
            action_kinds={"tool.dispatch"},
            target_ids={"target:local"},
            environments={"local-testing"},
        )
        await service.set_grant(admin, grant)
    await service.set_reviewer_group(admin, "human_reviewers", [principals["current_human"].principal_id])
    await service.set_reviewer_group(admin, "self_test_reviewers", [principals["self_test"].principal_id])

    # Historical rows are byte-identical: same action bytes, decision digest and identity.
    detail = await service.detail(principals["legacy_human"], "prior:action:1")
    assert canonical_bytes(detail.action) == fixture["action_bytes"]
    assert detail.receipt == fixture["receipt"]
    assert detail.receipt.decision.decided_by == "human:legacy"
    assert detail.receipt.decision.decision_id == fixture["decision_id"]
    async with database.sessions() as session:
        stored = await session.get(Decision, (OWNER, "prior:action:1"))
        assert stored.body == fixture["decision_body"]
        assert stored.sha256 == fixture["decision_digest"]
        assert stored.decision_id == fixture["decision_id"]

    # New actions are reviewable by the newly provisioned identities; the legacy
    # identity remains valid and unchanged.
    for index, name in enumerate(("current_human", "self_test"), start=1):
        request_id = f"prior:action:new:{index}"
        pending = await service.submit(
            principals["requester"], _action(fixture["schema_digest"], request_id, index), request_id
        )
        receipt = await service.decide(
            principals[name],
            request_id,
            ReviewCommand(
                action_sha256=pending.action_sha256,
                expected_revision=pending.revision,
                decision="approved",
                reason=f"Provisioned identity {name} reviewed the new exact action.",
            ),
        )
        assert receipt.decision.decided_by == principals[name].principal_id
    legacy = await service.detail(principals["legacy_human"], "prior:action:1")
    assert legacy.receipt.decision.decided_by == "human:legacy"

    async with database.sessions() as session:
        names = set(
            (
                await session.scalars(
                    select(PrincipalRecord.principal_id).where(PrincipalRecord.owner_id == OWNER)
                )
            ).all()
        )
        revisions = await session.scalar(
            select(func.count()).select_from(Decision).where(Decision.owner_id == OWNER)
        )
    assert names == {
        "admin:prior",
        "human:legacy",
        "requester:prior",
        "human:current",
        "simulation:reviewer",
    }
    assert revisions == 3
    await database.dispose()


async def test_core_still_rejects_unprovisioned_and_disabled_principals(prior_database):
    database = Database(prior_database["url"], allow_sqlite=True)
    await database.migrate()
    service = _service(database)
    principals = _principals()
    backend = DatabaseTokenBackend(service)

    ghost = Principal(
        owner_id=OWNER, principal_id="human:unprovisioned", role="human", scopes={"read", "review"}
    )
    with pytest.raises(AuthorizationError) as missing:
        await service.principal(OWNER, ghost.principal_id)
    assert missing.value.status_code == 401 and missing.value.code == "identity_revoked"
    with pytest.raises(AuthorizationError) as read:
        await service.detail(ghost, "prior:action:1")
    assert read.value.status_code == 403

    # The core refuses to mint a credential for a principal the registry lacks.
    with pytest.raises(AuthorizationError) as issuance:
        await backend.issue(principals["admin"], ghost.principal_id, "reviewer")
    assert issuance.value.status_code == 409 and issuance.value.code == "principal_disabled"

    # Provisioning cannot silently replace an existing identity with a different body,
    # so a migration cannot rename or expand the retained legacy principal.
    with pytest.raises(AuthorizationError) as drift:
        await service.bootstrap_principal(
            principals["legacy_human"].model_copy(
                update={"scopes": frozenset({"read", "review", "admin"})}
            )
        )
    assert drift.value.code == "identity_exists"

    # A disabled principal is rejected on authentication and on direct use.
    await service.register_principal(
        principals["admin"], principals["legacy_human"].model_copy(update={"disabled": True})
    )
    _, token = await backend.issue(principals["admin"], principals["requester"].principal_id, "service")
    await service.register_principal(
        principals["admin"], principals["requester"].model_copy(update={"disabled": True})
    )
    with pytest.raises(AuthorizationError) as disabled:
        await backend.authenticate(token)
    assert disabled.value.status_code == 401 and disabled.value.code == "unauthenticated"

    async with database.sessions() as session:
        audits = await session.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.owner_id == OWNER, AuditLog.event == "identity.updated")
        )
    assert audits >= 2
    await database.dispose()
