"""Opt-in joint profile: the real observer client against the real authorization app.

This runs only when the installed ``continuum_observer`` package is importable. It
uses the published contracts and authenticated ASGI transport; no sibling source
path, socket, production credential or host effect is involved. The observer
``PromotionService`` orchestration is exercised in that project's own suite, which
owns its store/artifact fixtures.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
from continuum_authorization_contracts import ActionEnvelope, ExecutionReceipt, RunLink

pytest.importorskip("continuum_observer", reason="Optional observer artifact is not installed.")

from continuum_observer.approvals import AuthorizationClient  # noqa: E402
from continuum_observer.contracts import ClaimRequest, OperationContext  # noqa: E402
from continuum_observer.errors import Conflict, Forbidden  # noqa: E402

pytestmark = pytest.mark.joint


@pytest.fixture
async def observer_stack(api_stack):
    api_stack.action_obj = ActionEnvelope.model_validate(api_stack.action)
    owner = api_stack.action_obj.actor.owner_id
    transport = httpx.ASGITransport(app=api_stack.app)
    clients = {}

    def bound(kind: str) -> AuthorizationClient:
        if kind not in clients:
            clients[kind] = AuthorizationClient(
                httpx.AsyncClient(
                    transport=transport,
                    base_url="http://test",
                    headers={"Authorization": "Bearer " + api_stack.tokens[kind]},
                ),
                owner_id=owner,
                principal_id={
                    "requester": "observer_demo",
                    "executor": "executor_demo",
                    "admin": "admin_demo",
                }[kind],
                allow_insecure_test_transport=True,
            )
        return clients[kind]

    context = OperationContext(
        operation_id="observer:joint:1",
        idempotency_key="observer:joint:1",
        actor=api_stack.action_obj.actor,
        run=RunLink(environment_id="disposable_demo"),
    )
    executor_context = context.model_copy(update={"actor": bound("executor").bound_actor})
    recovery_context = context.model_copy(update={"actor": bound("admin").bound_actor})
    try:
        yield {
            "stack": api_stack,
            "requester": bound("requester"),
            "executor": bound("executor"),
            "recovery": bound("admin"),
            "context": context,
            "executor_context": executor_context,
            "recovery_context": recovery_context,
            "owner": owner,
        }
    finally:
        for client in clients.values():
            await client.client.aclose()


async def test_real_observer_client_recovers_with_a_separate_identity(observer_stack):
    stack = observer_stack
    client = stack["requester"]
    receipt = await client.submit(stack["context"], stack["stack"].action_obj)
    assert receipt.state == "pending"
    approved = await stack["stack"].client.post(
        f"/v1/actions/{receipt.request_id}/decision",
        headers=stack["stack"].headers("reviewer"),
        json={
            "action_sha256": receipt.action_sha256,
            "expected_revision": receipt.revision,
            "decision": "approved",
            "reason": "Joint profile review of the exact action.",
        },
    )
    assert approved.status_code == 200
    request = ClaimRequest(
        execution_id="execution:observer:1",
        action_sha256=receipt.action_sha256,
        expected_target_revision="demo_release_1",
    )
    executor = stack["executor"]
    claim = await executor.claim(stack["executor_context"], receipt.request_id, request)
    assert claim.state == "claimed"
    started = await executor.start_dispatch(stack["executor_context"], receipt.request_id, request)
    assert started.action_sha256 == receipt.action_sha256 and started.dispatch_fence
    uncertain = ExecutionReceipt(
        execution_id=request.execution_id,
        request_id=receipt.request_id,
        action_sha256=receipt.action_sha256,
        state="uncertain",
        recorded_at=datetime.now(UTC),
    )
    await executor.report_execution(stack["executor_context"], uncertain)
    assert (await executor.fetch(stack["executor_context"], receipt.request_id)).execution_state == "uncertain"

    # The ordinary executor credential is refused recovery authority.
    with pytest.raises(Forbidden):
        await executor.reconcile_execution(
            stack["executor_context"],
            uncertain.model_copy(update={"state": "succeeded"}),
            proof={"artifact_id": "host:journal:1", "sha256": "1" * 64},
        )

    recovered = await stack["recovery"].reconcile_execution(
        stack["recovery_context"],
        uncertain.model_copy(update={"state": "succeeded"}),
        proof={"artifact_id": "host:journal:1", "sha256": "1" * 64},
    )
    assert recovered.execution_state == "succeeded"
    # Losing the response and replaying the identical proof is a safe discovery.
    replay = await stack["recovery"].reconcile_execution(
        stack["recovery_context"],
        uncertain.model_copy(update={"state": "succeeded"}),
        proof={"artifact_id": "host:journal:1", "sha256": "1" * 64},
    )
    assert replay == recovered
    with pytest.raises(Conflict):
        await stack["recovery"].reconcile_execution(
            stack["recovery_context"],
            uncertain.model_copy(update={"state": "failed"}),
            proof={"artifact_id": "host:journal:1", "sha256": "1" * 64},
        )
    assert (await executor.fetch(stack["executor_context"], receipt.request_id)).execution_state == "succeeded"
