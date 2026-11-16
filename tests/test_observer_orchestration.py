"""Opt-in joint orchestration profile: real observer service + real authorization app.

Requires the sibling observer source on ``PYTHONPATH``. It exercises
``PromotionService`` itself (not only the client), including the durable reporting
intent across an authorization outage, a process restart, and a lost response.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import httpx
import pytest
from continuum_authorization_contracts import (
    ActionEnvelope,
    ExecutionReceipt,
    content_digest,
)

pytest.importorskip("continuum_observer", reason="Optional observer artifact is not installed.")
pytest.importorskip("continuum_observer.persistence", reason="Observer persistence is unavailable.")

from continuum_observer.approvals import (  # noqa: E402  # noqa: E402
    AuthorizationClient,
    AuthorizationUnavailable,
    PromotionService,
    ReviewPackage,
)
from continuum_observer.contracts import Actor, OperationContext, RunLink  # noqa: E402
from continuum_observer.persistence import Database as ObserverDatabase  # noqa: E402
from continuum_observer.snapshots.artifacts import ArtifactStore  # noqa: E402

from continuum_authorization.claims.host import MemoryHost  # noqa: E402
from continuum_authorization.policies.models import (  # noqa: E402
    PolicyDefinition,
    PolicyRule,
    SchemaRegistration,
)

pytestmark = [pytest.mark.joint, pytest.mark.asyncio]

OWNER = "owner_demo"
TARGET = "demo_service"
ENVIRONMENT = "test_demo"
REVISION = "demo_release_1"
POLICY = "policy_observer"


class EvidenceHost(MemoryHost):
    """Test host that sources exact evidence bytes from the observer artifact store."""

    def __init__(self, artifacts: ArtifactStore):
        super().__init__(test_mode=True, revisions={(OWNER, ENVIRONMENT, TARGET): REVISION})
        self._artifacts = artifacts

    async def _hydrate(self, action: ActionEnvelope) -> None:
        for ref in action.evidence:
            key = (action.actor.owner_id, ref.artifact_id)
            if key not in self.artifacts:
                self.artifacts[key] = await self._artifacts.get(action.actor.owner_id, ref)

    async def verify_evidence(self, action: ActionEnvelope) -> None:
        await self._hydrate(action)
        await super().verify_evidence(action)

    async def pin_evidence(self, action: ActionEnvelope) -> None:
        await self._hydrate(action)
        await super().pin_evidence(action)


class PromotionHost:
    """Trusted fake promotion host: one effect, read-only discovery afterwards."""

    def __init__(self, artifacts: ArtifactStore):
        self.artifacts = artifacts
        self.calls = 0
        self.lose_ack = False
        self.terminal: ExecutionReceipt | None = None

    async def current_revision(self, context, target_id, target_environment):
        return REVISION

    async def authorize(self, context, action):
        return True

    async def execute(self, context, action, claim, dispatch):
        assert dispatch.dispatch_fence and dispatch.execution_id == claim.execution_id
        self.calls += 1
        if self.lose_ack:
            raise ConnectionError("host acknowledgement lost after the effect")
        return None

    async def reconcile(self, context, action, claim):
        return self.terminal


class FlakyRecovery:
    """Recovery transport with injectable pre-commit and post-commit failures."""

    def __init__(self, real: AuthorizationClient):
        self.real = real
        self.fail_before_commit = 0
        self.lose_response = 0
        self.calls = 0

    @property
    def bound_actor(self):
        return self.real.bound_actor

    async def reconcile_execution(self, context, receipt, *, proof):
        self.calls += 1
        if self.fail_before_commit:
            self.fail_before_commit -= 1
            raise AuthorizationUnavailable("injected outage before commit")
        result = await self.real.reconcile_execution(context, receipt, proof=proof)
        if self.lose_response:
            self.lose_response -= 1
            raise AuthorizationUnavailable("injected lost reconciliation response")
        return result


def client_for(stack, token: str) -> AuthorizationClient:
    return AuthorizationClient(
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack.app),
            base_url="http://test",
            headers={"Authorization": "Bearer " + token},
        ),
        owner_id=OWNER,
        principal_id={
            stack.tokens["requester"]: "observer_demo",
            stack.tokens["executor"]: "executor_demo",
            stack.tokens["admin"]: "admin_demo",
        }[token],
        allow_insecure_test_transport=True,
    )


async def seed_review(store, artifacts):
    baseline = {"snapshots": [{"snapshot_id": "snapshot"}], "boundary": "pre_turn"}
    evaluator = content_digest({"evaluator": "protected"})
    manifest = {
        "candidate_id": "candidate",
        "experiment_id": "experiment",
        "baseline_sha256": content_digest(baseline),
        "evaluator_sha256": evaluator,
        "source": "v2",
    }
    requester = Actor(
        principal_id="observer_demo", owner_id=OWNER, role="observer", agent_id="observer_1"
    )
    seed_context = OperationContext(
        operation_id="observer:seed",
        idempotency_key="observer:seed",
        actor=requester,
        run=RunLink(environment_id="env_observer"),
    )
    from continuum_observer.contracts import canonical_bytes

    manifest_ref = await artifacts.put(seed_context, canonical_bytes(manifest), "application/json")
    report_ref = await artifacts.put(seed_context, b'{"eligible":true}', "application/json")
    await store.create("experiments", OWNER, "experiment", {"plan": {"baseline": baseline}}, state="completed")
    await store.create(
        "candidates",
        OWNER,
        "candidate",
        {
            "manifest": manifest,
            "manifest_sha256": content_digest(manifest),
            "manifest_artifact": manifest_ref.model_dump(mode="json"),
            "experiment_id": "experiment",
            "candidate_id": "candidate",
        },
        state="sealed",
    )
    await store.create(
        "comparisons",
        OWNER,
        "comparison",
        {
            "candidate_id": "candidate",
            "candidate_sha256": content_digest(manifest),
            "evaluator_sha256": evaluator,
            "eligible": True,
            "report_artifact": report_ref.model_dump(mode="json"),
        },
    )
    await store.create("snapshots", OWNER, "snapshot", {"name": "baseline"}, state="ready")
    return ReviewPackage(
        candidate_id="candidate",
        candidate_sha256=content_digest(manifest),
        comparison_id="comparison",
        baseline_sha256=content_digest(baseline),
        evaluator_sha256=evaluator,
        evidence=(report_ref,),
        snapshot_ids=("snapshot",),
        target_id=TARGET,
        target_environment=ENVIRONMENT,
        expected_target_revision=REVISION,
        policy_revision=POLICY,
        migration_plan="No state migration",
        rollback_plan="Restore retained source after a separate review; state format unchanged",
        limitations=("One synthetic case",),
    )


async def approve(stack, request_id: str) -> None:
    receipt = (await stack.client.get(f"/v1/actions/{request_id}", headers=stack.headers("requester"))).json()
    response = await stack.client.post(
        f"/v1/actions/{request_id}/decision",
        headers=stack.headers("reviewer"),
        json={
            "action_sha256": receipt["action_sha256"],
            "expected_revision": receipt["revision"],
            "decision": "approved",
            "reason": "Joint orchestration review of the exact action.",
        },
    )
    assert response.status_code == 200, response.text


@pytest.fixture
async def joint(tmp_path):
    observer_db = ObserverDatabase(f"sqlite+aiosqlite:///{tmp_path / 'observer.sqlite'}", test_mode=True)
    await observer_db.initialize()
    store = observer_db.store
    artifacts = ArtifactStore(tmp_path / "artifacts", store)
    yield {"store": store, "artifacts": artifacts}
    await observer_db.dispose()


@pytest.fixture
async def stack(api_stack):
    return api_stack


async def build_stack(joint, stack, *, recovery=None, host=None):
    requester = client_for(stack, stack.tokens["requester"])
    executor = client_for(stack, stack.tokens["executor"])
    admin = recovery or client_for(stack, stack.tokens["admin"])
    host = host or PromotionHost(joint["artifacts"])
    service = PromotionService(
        joint["store"],
        joint["artifacts"],
        requester,
        host,
        approval_executor=executor,
        approval_recovery=admin,
    )
    submit_context = OperationContext(
        operation_id="observer:review:1",
        idempotency_key="observer:review:1",
        actor=Actor(
            principal_id="observer_demo", owner_id=OWNER, role="observer", agent_id="observer_1"
        ),
        run=RunLink(environment_id="env_observer"),
    )
    dispatch_context = submit_context.model_copy(
        update={
            "operation_id": "observer:dispatch:1",
            "idempotency_key": "observer:dispatch:1",
            "actor": Actor(principal_id="executor_demo", owner_id=OWNER, role="service"),
        }
    )
    return service, host, submit_context, dispatch_context


async def prepare(stack, joint):
    """Register the observer review schema/policy and install the bridged host."""
    admin = await stack.backend.authenticate(stack.tokens["admin"])
    await stack.service.register_schema(
        admin,
        SchemaRegistration(
            action_kind="candidate.promote",
            version="observer:v1",
            schema_document=ReviewPackage.model_json_schema(),
            description="Observer promotion review package.",
        ),
    )
    await stack.service.register_policy(
        admin,
        PolicyDefinition(
            revision=POLICY,
            rules=(
                PolicyRule(
                    rule_id="review_observer",
                    effect="review",
                    action_kinds=("candidate.promote",),
                    environments=(ENVIRONMENT,),
                    targets=(TARGET,),
                    reviewer_group="release_reviewers",
                    reason="A separate reviewer must inspect the exact candidate and evidence.",
                ),
            ),
        ),
    )
    stack.service.host = EvidenceHost(joint["artifacts"])
    package = await seed_review(joint["store"], joint["artifacts"])
    host = PromotionHost(joint["artifacts"])
    service, host, submit_context, dispatch_context = await build_stack(
        joint, stack, host=host
    )
    receipt = await service.submit_for_review(submit_context, package)
    await approve(stack, receipt.request_id)
    return service, host, submit_context, dispatch_context, receipt


def proof_receipt(receipt, execution_id, proof):
    return ExecutionReceipt(
        execution_id=execution_id,
        request_id=receipt.request_id,
        action_sha256=receipt.action_sha256,
        state="succeeded",
        recorded_at=datetime.now(UTC),
        result=proof,
    )


async def test_recovery_reporting_survives_outage_restart_and_response_loss(stack, joint):
    stack.action_obj = ActionEnvelope.model_validate(stack.action)
    service, host, submit_context, dispatch_context, receipt = await prepare(stack, joint)
    # 1. The host loses its acknowledgement; the executor honestly reports uncertain.
    host.lose_ack = True
    first = await service.dispatch(dispatch_context, receipt.request_id)
    assert first.state == "uncertain" and host.calls == 1
    assert (
        await stack.client.get(
            f"/v1/actions/{receipt.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "uncertain"

    # 2. Read-only discovery finds a terminal outcome with immutable proof.
    proof_bytes = b'{"host":"journal","outcome":"succeeded"}'
    proof = await joint["artifacts"].put(submit_context, proof_bytes, "application/json")
    host.terminal = proof_receipt(receipt, first.execution_id, proof)
    flaky = FlakyRecovery(client_for(stack, stack.tokens["admin"]))
    service, host, _, dispatch_context = await build_stack(
        joint, stack, recovery=flaky, host=host
    )
    # Both in-dispatch attempts fail, so only a durable intent can recover later.
    flaky.fail_before_commit = 2

    # 3. Recovery fails before commit; local truth and server truth disagree.
    discovered = await service.dispatch(dispatch_context, receipt.request_id)
    assert discovered.state == "succeeded" and host.calls == 1
    effect_id = discovered.execution_id
    row = await joint["store"].get("effect_intents", OWNER, effect_id)
    assert row.data["report"]["kind"] == "reconciliation"
    assert row.data["report"]["acknowledged_sha256"] is None
    assert flaky.calls == 2
    assert (
        await stack.client.get(
            f"/v1/actions/{receipt.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "uncertain"

    # 4. A restarted process retries the durable intent without repeating the host call.
    restarted, _, _, dispatch_context = await build_stack(
        joint, stack, recovery=flaky, host=host
    )
    assert (await restarted.report_pending(dispatch_context))["acknowledged"] == 1
    assert (
        await stack.client.get(
            f"/v1/actions/{receipt.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "succeeded"
    assert host.calls == 1

    # 5. The acknowledgement is tied to the exact receipt and is not re-sent.
    assert (await restarted.report_pending(dispatch_context))["acknowledged"] == 0
    row = await joint["store"].get("effect_intents", OWNER, effect_id)
    assert row.data["report"]["acknowledged_sha256"] == content_digest(host.terminal)


async def test_lost_reconciliation_response_replays_the_same_proof(stack, joint):
    stack.action_obj = ActionEnvelope.model_validate(stack.action)
    service, host, submit_context, dispatch_context, receipt = await prepare(stack, joint)
    host.lose_ack = True
    first = await service.dispatch(dispatch_context, receipt.request_id)
    proof = await joint["artifacts"].put(submit_context, b"host-proof", "application/json")
    host.terminal = proof_receipt(receipt, first.execution_id, proof)
    flaky = FlakyRecovery(client_for(stack, stack.tokens["admin"]))
    service, host, _, dispatch_context = await build_stack(
        joint, stack, recovery=flaky, host=host
    )
    # The server commits on the first call; every response in this dispatch is lost.
    flaky.lose_response = 2
    result = await service.dispatch(dispatch_context, receipt.request_id)
    assert result.state == "succeeded"
    row = await joint["store"].get("effect_intents", OWNER, result.execution_id)
    assert row.data["report"]["acknowledged_sha256"] is None  # response was lost
    # The identical receipt and proof replay after the server already committed.
    assert (await service.report_pending(dispatch_context))["acknowledged"] == 1
    assert (
        await stack.client.get(
            f"/v1/actions/{receipt.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "succeeded"
    assert host.calls == 1


async def test_scheduled_reporting_delivers_a_later_receipt_without_reexecution(stack, joint):
    """R3-001: an acknowledged earlier receipt cannot hide a later pending one."""
    stack.action_obj = ActionEnvelope.model_validate(stack.action)
    service, host, submit_context, dispatch_context, first = await prepare(stack, joint)
    delivered_first = await service.dispatch(dispatch_context, first.request_id)
    assert delivered_first.state == "succeeded"
    assert (
        await stack.client.get(
            f"/v1/actions/{first.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "succeeded"

    package = await seed_review(joint["store"], joint["artifacts"])
    second_context = submit_context.model_copy(
        update={"operation_id": "observer:review:2", "idempotency_key": "observer:review:2"}
    )
    second = await service.submit_for_review(second_context, package)
    await approve(stack, second.request_id)
    original = service._executor().report_execution
    attempts = []

    async def outage(context, result):
        attempts.append(result.execution_id)
        raise AuthorizationUnavailable("injected execution-report outage")

    service._executor().report_execution = outage
    try:
        retained = await service.dispatch(dispatch_context, second.request_id)
        assert retained.state == "succeeded"
    finally:
        service._executor().report_execution = original
    assert attempts  # the receipt exists locally but never reached authorization
    assert host.calls == 2
    assert (
        await stack.client.get(
            f"/v1/actions/{second.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "claimed"

    # A bounded scheduled tick must pass the acknowledged head and deliver later.
    acknowledged = 0
    for _ in range(6):
        counts = await service.report_pending(dispatch_context, limit=1)
        acknowledged += counts["acknowledged"]
        if acknowledged:
            break
    assert acknowledged == 1
    assert (
        await stack.client.get(
            f"/v1/actions/{second.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "succeeded"
    assert host.calls == 2  # no effect was repeated to trigger delivery


async def test_failed_uncertain_report_is_delivered_later(stack, joint):
    stack.action_obj = ActionEnvelope.model_validate(stack.action)
    service, host, submit_context, dispatch_context, receipt = await prepare(stack, joint)
    host.lose_ack = True
    original = service._executor().report_execution

    async def outage(context, result):
        raise AuthorizationUnavailable("injected execution-report outage")

    service._executor().report_execution = outage
    try:
        uncertain = await service.dispatch(dispatch_context, receipt.request_id)
        assert uncertain.state == "uncertain"
    finally:
        service._executor().report_execution = original
    # Discovery is unknown and must not suppress delivery of the retained report.
    host.terminal = None
    retried = await service.dispatch(dispatch_context, receipt.request_id)
    assert retried.state == "uncertain"
    assert (
        await stack.client.get(
            f"/v1/actions/{receipt.request_id}", headers=stack.headers("executor")
        )
    ).json()["execution_state"] == "uncertain"
    assert host.calls == 1
    assert hashlib.sha256(json.dumps(retried.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()
