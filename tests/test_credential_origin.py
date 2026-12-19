"""R7 acceptance: credential retirement must be origin-qualified and permission-checked.

The recheck found the app's credential pool asking database B's backend to revoke a key
that lived in database A, swallowing the resulting not-found and forgetting a still-valid
key. This module proves the core contract that makes correct routing possible: a backend
can only revoke keys in its own database, revocation is owner-scoped, the current
administrator permission is rechecked, and audit history stays in the origin database.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import pytest_asyncio
from host_fixtures import EVIDENCE_SCHEMA
from perennial_authorization_contracts import ActionEnvelope, RunLink
from sqlalchemy import func, select

from perennial_authorization.api.auth import DatabaseTokenBackend
from perennial_authorization.claims.host import MemoryHost
from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal, ResourceGrant
from perennial_authorization.persistence.database import Database
from perennial_authorization.persistence.models import ApiCredential, AuditLog
from perennial_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from perennial_authorization.service import AuthorizationService

OWNER = "owner:shared"


async def _build(directory) -> SimpleNamespace:
    directory.mkdir(parents=True, exist_ok=True)
    database = Database(f"sqlite+aiosqlite:///{directory / 'authorization.db'}", allow_sqlite=True)
    await database.migrate()
    host = MemoryHost(
        test_mode=True, revisions={(OWNER, "local-testing", "target:local"): "rev:1"}
    )
    service = AuthorizationService(
        database, host=host, cursor_secret=b"credential-origin-acceptance-32bytes!"
    )
    admin = Principal(
        owner_id=OWNER, principal_id="admin:shared", role="human", scopes={"admin", "read"}
    )
    requester = Principal(
        owner_id=OWNER,
        principal_id="requester:shared",
        role="application",
        scopes={"submit", "read", "cancel"},
    )
    await service.bootstrap_principal(admin)
    await service.register_principal(admin, requester)
    await service.set_grant(
        admin,
        ResourceGrant(
            grant_id="grant:requester",
            principal_id=requester.principal_id,
            operations={"submit", "read", "cancel"},
            action_kinds={"tool.dispatch"},
            target_ids={"target:local"},
            environments={"local-testing"},
        ),
    )
    digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="1",
            description="Credential-origin acceptance operation.",
            schema_document=EVIDENCE_SCHEMA,
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:origin",
            rules=(
                PolicyRule(rule_id="review:origin", effect="review", reason="Exact review required."),
            ),
        ),
    )
    return SimpleNamespace(
        directory=directory,
        database=database,
        service=service,
        backend=DatabaseTokenBackend(service),
        admin=admin,
        requester=requester,
        schema_digest=digest,
    )


def _action(digest: str, request_id: str) -> ActionEnvelope:
    return ActionEnvelope(
        request_id=request_id,
        action_kind="tool.dispatch",
        actor=Principal(
            owner_id=OWNER,
            principal_id="requester:shared",
            role="application",
            scopes={"submit", "read", "cancel"},
        ).actor,
        run=RunLink(environment_id="origin:run"),
        target_id="target:local",
        target_environment="local-testing",
        expected_target_revision="rev:1",
        payload={"value": 1},
        payload_schema_sha256=digest,
        policy_revision="policy:origin",
    )


@pytest_asyncio.fixture
async def two_databases(tmp_path):
    origin = await _build(tmp_path / "origin")
    other = await _build(tmp_path / "other")
    yield SimpleNamespace(origin=origin, other=other)
    await origin.database.dispose()
    await other.database.dispose()


async def test_a_key_cannot_be_revoked_through_another_database_backend(two_databases):
    origin, other = two_databases.origin, two_databases.other
    assert origin.service.database.url != other.service.database.url

    key_id, token = await origin.backend.issue(origin.admin, origin.requester.principal_id, "service")
    assert (await origin.backend.authenticate(token)).principal_id == origin.requester.principal_id

    # Same owner label, different database: the other backend must not find the key.
    with pytest.raises(AuthorizationError) as wrong_origin:
        await other.backend.revoke(other.admin, key_id)
    assert wrong_origin.value.status_code == 404 and wrong_origin.value.code == "not_found"

    # The origin key is untouched: still authenticates, still not revoked.
    assert (await origin.backend.authenticate(token)).principal_id == origin.requester.principal_id
    async with origin.database.sessions() as session:
        row = await session.get(ApiCredential, key_id)
        assert row.owner_id == OWNER and row.revoked is False

    # The other backend cannot authenticate an origin token either.
    with pytest.raises(AuthorizationError) as foreign_token:
        await other.backend.authenticate(token)
    assert foreign_token.value.status_code == 401

    # Correct-origin retirement succeeds and is visible only in the origin database.
    await origin.backend.revoke(origin.admin, key_id)
    with pytest.raises(AuthorizationError) as retired:
        await origin.backend.authenticate(token)
    assert retired.value.status_code == 401 and retired.value.code == "unauthenticated"
    async with origin.database.sessions() as session:
        revoked_audits = await session.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.owner_id == OWNER, AuditLog.event == "credential.revoked")
        )
    async with other.database.sessions() as session:
        other_audits = await session.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.owner_id == OWNER, AuditLog.event == "credential.revoked")
        )
    assert revoked_audits == 1
    assert other_audits == 0


async def test_revocation_rechecks_current_administrator_permission(two_databases):
    origin = two_databases.origin
    key_id, token = await origin.backend.issue(origin.admin, origin.requester.principal_id, "service")

    # A principal without current administrative scope cannot retire the key.
    narrowed = origin.admin.model_copy(update={"scopes": frozenset({"read"})})
    with pytest.raises(AuthorizationError) as denied:
        await origin.backend.revoke(narrowed, key_id)
    assert denied.value.status_code == 403
    assert (await origin.backend.authenticate(token)).principal_id == origin.requester.principal_id

    # A disabled administrator cannot retire it either, even with a stale in-memory body.
    await origin.service.register_principal(
        origin.admin, origin.admin.model_copy(update={"disabled": True})
    )
    with pytest.raises(AuthorizationError) as disabled:
        await origin.backend.revoke(origin.admin, key_id)
    assert disabled.value.status_code == 403

    # A disabled identity cannot restore itself; a separate current administrator can
    # still perform the retirement through the origin backend.
    with pytest.raises(AuthorizationError) as self_restore:
        await origin.service.register_principal(origin.admin, origin.admin)
    assert self_restore.value.status_code == 403
    second_admin = Principal(
        owner_id=OWNER, principal_id="admin:second", role="human", scopes={"admin", "read"}
    )
    await origin.service.bootstrap_principal(second_admin)
    await origin.backend.revoke(second_admin, key_id)
    with pytest.raises(AuthorizationError):
        await origin.backend.authenticate(token)


async def test_expiry_and_confirmed_revocation_stay_distinct_states(two_databases):
    origin = two_databases.origin
    expiring_key, expiring_token = await origin.backend.issue(
        origin.admin,
        origin.requester.principal_id,
        "service",
        expires_at=None,
    )
    revoked_key, revoked_token = await origin.backend.issue(
        origin.admin, origin.requester.principal_id, "service"
    )
    await origin.backend.revoke(origin.admin, revoked_key)

    async with origin.database.sessions() as session:
        expiring_row = await session.get(ApiCredential, expiring_key)
        revoked_row = await session.get(ApiCredential, revoked_key)
        retained = await session.scalar(
            select(func.count()).select_from(ApiCredential).where(ApiCredential.owner_id == OWNER)
        )
    # A revoked credential is retained with its hash and an explicit revocation state;
    # revocation does not delete history and is distinct from a mere expiry field.
    assert revoked_row.revoked is True
    assert revoked_row.expires_at is None
    assert expiring_row.revoked is False
    assert retained == 2
    # Both hashed rows are retained, but only the unrevoked key still authenticates.
    assert (await origin.backend.authenticate(expiring_token)).principal_id == origin.requester.principal_id
    with pytest.raises(AuthorizationError):
        await origin.backend.authenticate(revoked_token)


async def test_credentials_are_owner_scoped_within_one_database(two_databases):
    origin = two_databases.origin
    beta_admin = Principal(
        owner_id="owner:beta", principal_id="admin:beta", role="human", scopes={"admin", "read"}
    )
    beta_requester = Principal(
        owner_id="owner:beta",
        principal_id="requester:beta",
        role="application",
        scopes={"submit", "read"},
    )
    await origin.service.bootstrap_principal(beta_admin)
    await origin.service.register_principal(beta_admin, beta_requester)
    beta_key, beta_token = await origin.backend.issue(
        beta_admin, beta_requester.principal_id, "service"
    )

    with pytest.raises(AuthorizationError) as cross_owner:
        await origin.backend.revoke(origin.admin, beta_key)
    assert cross_owner.value.status_code == 404
    assert (await origin.backend.authenticate(beta_token)).owner_id == "owner:beta"

    # Each owner still submits under its own identity without cross-owner leakage.
    receipt = await origin.service.submit(
        origin.requester, _action(origin.schema_digest, "origin:action:1"), "origin:action:1"
    )
    assert receipt.request_id == "origin:action:1"
    with pytest.raises(AuthorizationError) as invisible:
        await origin.service.get(beta_requester, "origin:action:1")
    assert invisible.value.status_code == 404
