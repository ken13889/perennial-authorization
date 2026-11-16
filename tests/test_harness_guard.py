from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from adapter_fixtures import adapter_fixture
from continuum_authorization_contracts import ClaimRequest, ExecutionReceipt, content_digest

from continuum_authorization.adapters.harness import (
    EffectUncertain,
    FakeHarnessExecutor,
    OperationGuard,
    PreEffectRejected,
)
from continuum_authorization.errors import AuthorizationError


@pytest.fixture
async def env(tmp_path):
    fixture = await adapter_fixture(tmp_path)
    action = fixture.action()
    await fixture.service.submit(fixture.requester, action, action.request_id)
    await fixture.approve(action.request_id)
    executor = FakeHarnessExecutor(test_mode=True)
    executor.targets[(fixture.requester.owner_id, "test", "resource:test")] = "rev:1"
    request = ClaimRequest(
        execution_id="execution:1", action_sha256=content_digest(action), expected_target_revision="rev:1"
    )
    yield fixture, action, request, executor, OperationGuard(fixture.service, executor)
    await fixture.database.dispose()


async def test_single_fenced_host_effect_and_terminal_receipt(env):
    fixture, action, request, executor, guard = env
    result = await guard.execute(fixture.executor, action.request_id, request)
    assert result.state == "succeeded"
    assert executor.effect_count == 1
    assert (await fixture.service.get(fixture.requester, action.request_id)).execution_state == "succeeded"
    with pytest.raises(EffectUncertain):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == 1


async def test_concurrent_same_attempt_starts_one_effect(env):
    fixture, action, request, executor, guard = env
    results = await asyncio.gather(
        *(guard.execute(fixture.executor, action.request_id, request) for _ in range(8)),
        return_exceptions=True,
    )
    assert executor.effect_count == 1
    assert sum(not isinstance(result, BaseException) for result in results) == 1


async def test_changed_attempt_never_reuses_approval(env):
    fixture, action, request, executor, guard = env
    await fixture.service.claim(fixture.executor, action.request_id, request)
    with pytest.raises(AuthorizationError, match="Another execution"):
        await guard.execute(
            fixture.executor, action.request_id, request.model_copy(update={"execution_id": "execution:2"})
        )
    assert executor.effect_count == 0


async def test_current_host_revocation_after_review_blocks(env):
    fixture, action, request, executor, guard = env
    fixture.host.revoked.add((fixture.executor.owner_id, fixture.executor.principal_id))
    with pytest.raises(AuthorizationError, match="revoked"):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == 0


async def test_host_atomically_rechecks_target_at_effect_boundary(env):
    fixture, action, request, executor, guard = env
    # The authorization host's observation still says revision 1. The actual
    # fenced executor discovers a later change and refuses inside its effect lock.
    executor.targets[(fixture.requester.owner_id, "test", "resource:test")] = "rev:2"
    with pytest.raises(PreEffectRejected, match="revision changed"):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == 0
    assert (await fixture.service.get(fixture.requester, action.request_id)).execution_state == "failed"


@pytest.mark.parametrize("crash,effects", [("before", 0), ("after", 1)])
async def test_crash_outcome_is_uncertain_and_never_blindly_retried(env, crash, effects):
    fixture, action, request, executor, guard = env
    executor.failure = crash
    with pytest.raises(EffectUncertain):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == effects
    assert (await fixture.service.get(fixture.requester, action.request_id)).execution_state == "uncertain"
    with pytest.raises(EffectUncertain):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == effects
    observation = await guard.inspect(fixture.executor, action.request_id, request.execution_id)
    assert observation.state == ("succeeded" if effects else "not_started")


async def test_lost_acknowledgement_reconciles_existing_host_receipt(env):
    fixture, action, request, executor, guard = env
    executor.failure = "after"
    with pytest.raises(EffectUncertain):
        await guard.execute(fixture.executor, action.request_id, request)
    observed = await guard.inspect(fixture.executor, action.request_id, request.execution_id)
    assert observed.state == "succeeded"
    await fixture.service.reconcile_execution(
        fixture.admin,
        action.request_id,
        ExecutionReceipt(
            execution_id=request.execution_id,
            request_id=action.request_id,
            action_sha256=request.action_sha256,
            state="succeeded",
            recorded_at=datetime.now(UTC),
        ),
        proof={"artifact_id": "host-receipt:test", "sha256": content_digest({"proof": observed.proof})},
    )
    assert (await fixture.service.get(fixture.requester, action.request_id)).execution_state == "succeeded"
    assert executor.effect_count == 1


@pytest.mark.parametrize("commit_before_loss", [False, True])
async def test_execution_report_acknowledgement_loss_preserves_single_effect(
    env, monkeypatch, commit_before_loss
):
    fixture, action, request, executor, guard = env
    original = fixture.service.report_execution

    async def lose_success_ack(principal, request_id, receipt):
        if receipt.state == "succeeded":
            if commit_before_loss:
                await original(principal, request_id, receipt)
            raise ConnectionError("synthetic receipt acknowledgement loss")
        return await original(principal, request_id, receipt)

    monkeypatch.setattr(fixture.service, "report_execution", lose_success_ack)
    with pytest.raises(EffectUncertain, match="acknowledgement"):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == 1
    stored = await fixture.service.get(fixture.requester, action.request_id)
    assert stored.execution_state == ("succeeded" if commit_before_loss else "uncertain")
    with pytest.raises(EffectUncertain):
        await guard.execute(fixture.executor, action.request_id, request)
    assert executor.effect_count == 1


def test_fake_host_requires_explicit_test_mode():
    with pytest.raises(ValueError, match="explicit test mode"):
        FakeHarnessExecutor(test_mode=False)
