"""A2: credential lifecycle, owner scoping and dedicated simulation identity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from continuum_authorization_contracts import ClaimRequest, ReviewCommand, content_digest
from host_fixtures import build_identity_lane

from continuum_authorization.api.auth import DevelopmentTokenBackend
from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal
from continuum_authorization.persistence.models import ApiCredential


@pytest_asyncio.fixture
async def identity_lane(tmp_path):
    lane = await build_identity_lane(tmp_path / "identity")
    yield lane
    await lane.database.dispose()


def command(receipt, *, decision="approved", reason="Reviewed the exact bound action."):
    return ReviewCommand(
        action_sha256=receipt.action_sha256,
        expected_revision=receipt.revision,
        decision=decision,
        reason=reason,
    )


async def test_reused_credential_reloads_principal_grants_and_revocation(identity_lane):
    lane = identity_lane
    simulated = await lane.backend.authenticate(lane.tokens["simulated"])
    assert simulated.principal_id == lane.simulated.principal_id
    assert "self_test_reviewers" in simulated.groups

    pending = await lane.service.submit(
        lane.requester, lane.local_action("identity:grants:1"), "identity:grants:1"
    )
    await lane.service.set_grant(
        lane.admin, lane.simulated_grant.model_copy(update={"active": False})
    )
    with pytest.raises(AuthorizationError) as revoked_grant:
        await lane.service.decide(simulated, "identity:grants:1", command(pending))
    assert revoked_grant.value.status_code == 403

    # The same credential becomes usable again when the durable grant is restored.
    await lane.service.set_grant(lane.admin, lane.simulated_grant)
    approved = await lane.service.decide(
        await lane.backend.authenticate(lane.tokens["simulated"]),
        "identity:grants:1",
        command(pending),
    )
    assert approved.decision.decided_by == lane.simulated.principal_id

    pending = await lane.service.submit(
        lane.requester, lane.local_action("identity:grants:2"), "identity:grants:2"
    )
    await lane.service.register_principal(
        lane.admin, lane.simulated.model_copy(update={"disabled": True})
    )
    with pytest.raises(AuthorizationError) as disabled:
        await lane.backend.authenticate(lane.tokens["simulated"])
    assert disabled.value.status_code == 401 and disabled.value.code == "unauthenticated"
    with pytest.raises(AuthorizationError) as disabled_use:
        await lane.service.decide(
            lane.simulated, "identity:grants:2", command(pending)
        )
    assert disabled_use.value.status_code == 403


async def test_expired_credentials_fail_without_a_fallback(identity_lane):
    lane = identity_lane
    key_id, token = await lane.backend.issue(
        lane.admin,
        lane.requester.principal_id,
        "service",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    assert (await lane.backend.authenticate(token)).principal_id == lane.requester.principal_id
    async with lane.database.transaction(lane.admin.owner_id) as session:
        row = await session.get(ApiCredential, key_id)
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(AuthorizationError) as expired:
        await lane.backend.authenticate(token)
    assert expired.value.status_code == 401 and expired.value.code == "unauthenticated"

    with pytest.raises(AuthorizationError) as invalid:
        await lane.backend.issue(
            lane.admin,
            lane.requester.principal_id,
            "service",
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
        )
    assert invalid.value.status_code == 422 and invalid.value.code == "invalid_expiry"

    # Revocation takes effect on the next authentication and retains the hashed row.
    admin_principal = await lane.backend.authenticate(lane.tokens["admin"])
    revoked_key, revoked_token = await lane.backend.issue(
        admin_principal, lane.requester.principal_id, "service"
    )
    await lane.backend.revoke(admin_principal, revoked_key)
    with pytest.raises(AuthorizationError) as revoked:
        await lane.backend.authenticate(revoked_token)
    assert revoked.value.status_code == 401 and revoked.value.code == "unauthenticated"
    async with lane.database.sessions() as session:
        row = await session.get(ApiCredential, revoked_key)
        assert row.revoked is True
        assert row.token_sha256 == token_digest(revoked_token)

    # A development credential backend cannot be instantiated in production, so a
    # failed database credential has nowhere broader to fall back to.
    with pytest.raises(ValueError):
        DevelopmentTokenBackend(lane.service, {}, environment="production")

    # An administrator principal using a service-kind credential cannot fall back to admin.
    _, service_token = await lane.backend.issue(
        admin_principal, admin_principal.principal_id, "service"
    )
    narrowed = await lane.backend.authenticate(service_token)
    assert "admin" not in narrowed.scopes
    with pytest.raises(AuthorizationError) as forbidden:
        await lane.service.register_principal(
            narrowed,
            Principal(
                owner_id=lane.admin.owner_id,
                principal_id="escalated:identity",
                role="service",
                scopes={"admin"},
            ),
        )
    assert forbidden.value.status_code == 403


async def test_credential_cleanup_is_owner_scoped(identity_lane):
    lane = identity_lane
    beta_admin = Principal(
        owner_id="owner:beta", principal_id="admin:beta", role="human", scopes={"admin", "read"}
    )
    beta_requester = Principal(
        owner_id="owner:beta",
        principal_id="requester:beta",
        role="application",
        scopes={"submit", "read"},
    )
    await lane.service.bootstrap_principal(beta_admin)
    await lane.service.register_principal(beta_admin, beta_requester)
    beta_key_id, beta_token = await lane.backend.issue(
        beta_admin, beta_requester.principal_id, "service"
    )

    # Owner alpha cannot revoke owner beta's key and must not observe a shared history.
    with pytest.raises(AuthorizationError) as missing:
        await lane.backend.revoke(lane.admin, beta_key_id)
    assert missing.value.status_code == 404 and missing.value.code == "not_found"
    assert (await lane.backend.authenticate(beta_token)).owner_id == "owner:beta"

    # The credential row retains its owner binding and only the token digest.
    async with lane.database.sessions() as session:
        row = await session.get(ApiCredential, beta_key_id)
        assert row.owner_id == "owner:beta"
        assert token_digest(beta_token) == row.token_sha256
        assert beta_token not in repr(row.__dict__)


def token_digest(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode()).hexdigest()


async def test_dedicated_simulation_reviewer_is_immutable_and_local_only(identity_lane):
    lane = identity_lane
    simulated = await lane.backend.authenticate(lane.tokens["simulated"])
    assert simulated.role == "service"
    assert simulated.scopes <= {"read", "review"}
    assert lane.simulated_grant.environments == {"local-testing"}

    pending = await lane.service.submit(
        lane.requester, lane.local_action("identity:local:immutable"), "identity:local:immutable"
    )
    reason = "Dedicated self-test principal reviewed the exact local action."
    decided = await lane.service.decide(
        simulated, "identity:local:immutable", command(pending, reason=reason)
    )
    assert decided.decision.decided_by == lane.simulated.principal_id
    replay = await lane.service.decide(
        await lane.backend.authenticate(lane.tokens["simulated"]),
        "identity:local:immutable",
        command(pending, reason=reason),
    )
    assert replay == decided
    assert replay.decision.decided_by == lane.simulated.principal_id
    assert replay.decision.reason == reason

    # A human reviewer cannot rewrite immutable provenance, even with the same outcome.
    human = await lane.backend.authenticate(lane.tokens["human"])
    with pytest.raises(AuthorizationError) as changed_reviewer:
        await lane.service.decide(
            human, "identity:local:immutable", command(pending, reason=reason)
        )
    assert changed_reviewer.value.code == "decision_conflict"
    with pytest.raises(AuthorizationError) as changed_outcome:
        await lane.service.decide(
            simulated, "identity:local:immutable", command(pending, decision="denied", reason=reason)
        )
    assert changed_outcome.value.code == "decision_conflict"


async def test_simulation_identity_cannot_submit_execute_or_review_production(identity_lane):
    lane = identity_lane
    simulated = await lane.backend.authenticate(lane.tokens["simulated"])

    with pytest.raises(AuthorizationError) as submit_denied:
        await lane.service.submit(
            simulated, lane.local_action("identity:sim:submit"), "identity:sim:submit"
        )
    assert submit_denied.value.status_code == 403

    pending = await lane.service.submit(
        lane.requester, lane.local_action("identity:sim:execute"), "identity:sim:execute"
    )
    await lane.service.decide(simulated, "identity:sim:execute", command(pending))
    with pytest.raises(AuthorizationError) as claim_denied:
        await lane.service.claim(
            simulated,
            "identity:sim:execute",
            ClaimRequest(
                execution_id="execution:sim",
                action_sha256=content_digest(lane.local_action("identity:sim:execute")),
                expected_target_revision="rev:local",
            ),
        )
    assert claim_denied.value.status_code == 403
    with pytest.raises(AuthorizationError) as cancel_denied:
        await lane.service.cancel(simulated, "identity:sim:execute", expected_revision=2)
    assert cancel_denied.value.status_code == 403

    production = await lane.service.submit(
        lane.requester, lane.production_action("identity:prod:denied"), "identity:prod:denied"
    )
    with pytest.raises(AuthorizationError) as prod_denied:
        await lane.service.decide(simulated, "identity:prod:denied", command(production))
    assert prod_denied.value.status_code == 403


async def test_human_and_simulation_decisions_remain_distinct(identity_lane):
    lane = identity_lane
    human = await lane.backend.authenticate(lane.tokens["human"])
    production = await lane.service.submit(
        lane.requester, lane.production_action("identity:prod:human"), "identity:prod:human"
    )
    decided = await lane.service.decide(
        human,
        "identity:prod:human",
        command(production, reason="Human reviewer inspected production evidence."),
    )
    assert decided.decision.decided_by == lane.human.principal_id

    simulated = await lane.backend.authenticate(lane.tokens["simulated"])
    local = await lane.service.submit(
        lane.requester, lane.local_action("identity:local:human"), "identity:local:human"
    )
    self_test = await lane.service.decide(
        simulated,
        "identity:local:human",
        command(local, reason="Self-test principal reviewed the local action."),
    )
    assert self_test.decision.decided_by == lane.simulated.principal_id
    assert self_test.decision.decided_by != decided.decision.decided_by
