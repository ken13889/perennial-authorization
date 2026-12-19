"""Real HTTP client/server integration for remote effect workers.

These tests use the authenticated ASGI application over in-memory transports: no
sockets, no real host effect, and no production credential. They exercise the
real recovery boundary, malformed responses, and lost acknowledgements.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
from perennial_authorization_contracts import (
    ActionEnvelope,
    ActionReceipt,
    ClaimRequest,
    ExecutionReceipt,
    content_digest,
)

from perennial_authorization.adapters.harness import (
    EffectUncertain,
    HostEffectResult,
    HostObservation,
    OperationGuard,
)
from perennial_authorization.adapters.remote import RemoteAuthorizationClient
from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal, ResourceGrant


class Host:
    """Fake trusted host operation boundary that records every start fence."""

    def __init__(self, *, fail_after_start: bool = False):
        self.calls: list[dict[str, str]] = []
        self.fail_after_start = fail_after_start

    async def execute(self, action, *, principal, execution_id, dispatch_token):
        self.calls.append(
            {"request_id": action.request_id, "execution_id": execution_id, "fence": dispatch_token}
        )
        if self.fail_after_start:
            raise RuntimeError("host died after accepting work")
        return HostEffectResult(state="succeeded", value={"released": True})

    async def inspect(self, action, *, execution_id):
        return HostObservation(state="succeeded", proof="host-journal:1")


class DroppingTransport(httpx.AsyncBaseTransport):
    """Forwards one matching request, then loses the response after commit."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, suffix: str = "/dispatch"):
        self.inner = inner
        self.suffix = suffix
        self.dropped = 0

    async def handle_async_request(self, request):
        response = await self.inner.handle_async_request(request)
        if request.url.path.endswith(self.suffix):
            self.dropped += 1
            raise httpx.ReadError("response lost after commit", request=request)
        return response


def _client(stack, token: str, transport=None):
    return httpx.AsyncClient(
        transport=transport or httpx.ASGITransport(app=stack.app),
        base_url="http://test",
        headers={"Authorization": "Bearer " + token},
    )


async def transports(stack):
    return (
        _client(stack, stack.tokens["requester"]),
        _client(stack, stack.tokens["executor"]),
        _client(stack, stack.tokens["admin"]),
    )


def claim_for(receipt: ActionReceipt, execution_id: str = "execution:remote:1") -> ClaimRequest:
    return ClaimRequest(
        execution_id=execution_id,
        action_sha256=receipt.action_sha256,
        expected_target_revision="demo_release_1",
    )


async def submit_and_approve(stack, remote, requester: Principal, key="remote:proposal:1"):
    receipt = await remote.submit(requester, stack.action_obj, key)
    approved = await stack.client.post(
        f"/v1/actions/{receipt.request_id}/decision",
        headers=stack.headers("reviewer"),
        json={
            "action_sha256": receipt.action_sha256,
            "expected_revision": receipt.revision,
            "decision": "approved",
            "reason": "Reviewed the exact remote proposal.",
        },
    )
    assert approved.status_code == 200
    return ActionReceipt.model_validate(approved.json())


async def principals(stack):
    return (
        await stack.backend.authenticate(stack.tokens["requester"]),
        await stack.backend.authenticate(stack.tokens["executor"]),
        await stack.backend.authenticate(stack.tokens["admin"]),
    )


@pytest.fixture
async def remote_stack(api_stack):
    api_stack.action_obj = ActionEnvelope.model_validate(api_stack.action)
    requester, executor, recovery = await transports(api_stack)
    try:
        yield api_stack, requester, executor, recovery
    finally:
        await requester.aclose()
        await executor.aclose()
        await recovery.aclose()


def remote_for(stack, requester, executor, recovery=None):
    return RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=requester,
        executor=executor,
        recovery=recovery,
    )


async def test_remote_client_and_guard_execute_one_fenced_effect(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    host = Host()
    guard = OperationGuard(remote, host)
    result = await guard.execute(executor, approved.request_id, request)
    assert result.state == "succeeded"
    assert len(host.calls) == 1
    assert host.calls[0]["fence"].startswith("fence:")
    assert host.calls[0]["execution_id"] == request.execution_id
    stored = await remote.get(executor, approved.request_id)
    assert stored.execution_state == "succeeded"
    with pytest.raises(EffectUncertain):
        await guard.execute(executor, approved.request_id, request)
    assert len(host.calls) == 1


async def test_remote_execution_is_refused_without_approval(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    receipt = await remote.submit(requester, stack.action_obj, "remote:unapproved:1")
    host = Host()
    with pytest.raises(Exception) as error:
        await OperationGuard(remote, host).execute(executor, receipt.request_id, claim_for(receipt))
    assert getattr(error.value, "code", None) == "not_approved"
    assert host.calls == []


async def test_requester_transport_cannot_claim_or_execute(remote_stack):
    stack, requester_transport, _, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=requester_transport,
        executor=requester_transport,
        reader=requester_transport,
        recovery=recovery_transport,
    )
    approved = await submit_and_approve(stack, remote, requester)
    host = Host()
    with pytest.raises(Exception) as error:
        await OperationGuard(remote, host).execute(executor, approved.request_id, claim_for(approved))
    assert getattr(error.value, "code", None) == "forbidden"
    assert host.calls == []
    receipt = await stack.client.get(
        f"/v1/actions/{approved.request_id}", headers=stack.headers("executor")
    )
    assert receipt.json()["execution_state"] == "not_started"


async def test_remote_client_refuses_another_owner_route(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    foreign = Principal(
        owner_id="owner:elsewhere", principal_id="executor:x", role="service", scopes={"execute"}
    )
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    with pytest.raises(PermissionError):
        await remote.detail(foreign, "approval_demo")


async def test_revocation_after_claim_blocks_the_start_fence(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, admin = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    assert (await remote.claim(executor, approved.request_id, request)).state == "claimed"
    await stack.service.set_grant(
        admin,
        ResourceGrant(
            grant_id="grant_executor",
            principal_id=executor.principal_id,
            operations=frozenset({"read"}),
            action_kinds={"candidate.promote"},
            target_ids={"demo_service"},
            environments={"test_demo"},
        ),
    )
    host = Host()
    with pytest.raises(Exception) as error:
        await OperationGuard(remote, host).execute(executor, approved.request_id, request)
    assert getattr(error.value, "code", None) == "forbidden"
    assert host.calls == []


async def test_lost_host_acknowledgement_stays_uncertain_without_second_effect(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    host = Host(fail_after_start=True)
    guard = OperationGuard(remote, host)
    with pytest.raises(EffectUncertain):
        await guard.execute(executor, approved.request_id, request)
    assert len(host.calls) == 1
    assert (await remote.get(executor, approved.request_id)).execution_state == "uncertain"
    with pytest.raises(EffectUncertain):
        await guard.execute(executor, approved.request_id, request)
    assert len(host.calls) == 1


async def test_remote_dispatch_receipt_binds_the_exact_digest(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    await remote.claim(executor, approved.request_id, request)
    started = await remote.mark_dispatch_started(executor, approved.request_id, request)
    assert started.request_id == approved.request_id
    assert started.execution_id == request.execution_id
    assert started.action_sha256 == approved.action_sha256
    assert started.dispatch_fence.startswith("fence:")
    assert started.started_at.utcoffset().total_seconds() == 0
    with pytest.raises(Exception) as error:
        await remote.mark_dispatch_started(executor, approved.request_id, request)
    assert getattr(error.value, "code", None) == "dispatch_already_started"


async def test_remote_submit_uses_requester_and_is_idempotent(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    first = await remote.submit(requester, stack.action_obj, "remote:repeat:1")
    second = await remote.submit(requester, stack.action_obj, "remote:repeat:1")
    assert first == second
    detail = await remote.detail(executor, first.request_id)
    assert content_digest(detail.action) == first.action_sha256
    assert detail.action.actor.principal_id == requester.principal_id


async def test_operator_recovery_is_restartable_and_never_redispatches(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, admin = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    host = Host(fail_after_start=True)
    with pytest.raises(EffectUncertain):
        await OperationGuard(remote, host).execute(executor, approved.request_id, request)
    uncertain = await remote.get(executor, approved.request_id)
    assert uncertain.execution_state == "uncertain"
    recorded_at = datetime.now(UTC)
    receipt = ExecutionReceipt(
        execution_id=request.execution_id,
        request_id=approved.request_id,
        action_sha256=approved.action_sha256,
        state="succeeded",
        recorded_at=recorded_at,
    )
    proof = {"artifact_id": "host:journal:1", "sha256": "1" * 64}
    first = await remote.reconcile_execution(
        admin, approved.request_id, receipt, proof=proof
    )
    assert first.execution_state == "succeeded"
    # Repeating the identical proof/outcome after a lost response is safe.
    replay = await remote.reconcile_execution(admin, approved.request_id, receipt, proof=proof)
    assert replay == first
    with pytest.raises(AuthorizationError) as error:
        await remote.reconcile_execution(
            admin, approved.request_id, receipt, proof={**proof, "sha256": "2" * 64}
        )
    assert error.value.status_code == 409
    # The executor identity cannot perform recovery, and no second effect occurs.
    executor_recovery = RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=requester_transport,
        executor=executor_transport,
        recovery=executor_transport,
    )
    with pytest.raises(AuthorizationError) as error:
        await executor_recovery.reconcile_execution(
            executor, approved.request_id, receipt, proof=proof
        )
    assert error.value.status_code == 403
    with pytest.raises(EffectUncertain):
        await OperationGuard(remote, host).execute(executor, approved.request_id, request)
    assert len(host.calls) == 1


async def test_lost_dispatch_acknowledgement_does_not_start_a_second_effect(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    inner = httpx.ASGITransport(app=stack.app)
    dropping = httpx.AsyncClient(
        transport=DroppingTransport(inner),
        base_url="http://test",
        headers={"Authorization": "Bearer " + stack.tokens["executor"]},
    )
    remote = RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=requester_transport,
        executor=executor_transport,
        recovery=recovery_transport,
    )
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    await remote.claim(executor, approved.request_id, request)
    losing = RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=requester_transport,
        executor=dropping,
        recovery=recovery_transport,
    )
    host = Host()
    try:
        with pytest.raises(EffectUncertain):
            await OperationGuard(losing, host).execute(executor, approved.request_id, request)
        # The server committed the start intent even though the response was lost.
        detail = await remote.detail(executor, approved.request_id)
        assert detail.receipt.execution_state in {"claimed", "uncertain"}
        with pytest.raises(EffectUncertain):
            await OperationGuard(remote, host).execute(executor, approved.request_id, request)
        assert host.calls == []
    finally:
        await dropping.aclose()


def _mock_remote(stack, handler):
    transport = httpx.MockTransport(handler)
    return RemoteAuthorizationClient(
        owner_id="owner_demo",
        requester=httpx.AsyncClient(transport=transport, base_url="http://test"),
        executor=httpx.AsyncClient(transport=transport, base_url="http://test"),
        recovery=httpx.AsyncClient(transport=transport, base_url="http://test"),
    )


@pytest.mark.parametrize(
    "mutation",
    [
        {"request_id": "other"},
        {"execution_id": "other"},
        {"action_sha256": "b" * 64},
        {"dispatch_fence": ""},
    ],
)
async def test_mismatched_dispatch_response_is_rejected_by_the_client(remote_stack, mutation):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    real = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, real, requester)
    request = claim_for(approved)
    good = {
        "request_id": approved.request_id,
        "execution_id": request.execution_id,
        "action_sha256": approved.action_sha256,
        "dispatch_fence": "fence:forged",
        "started_at": datetime.now(UTC).isoformat(),
    }

    def handler(request_message: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={**good, **mutation})

    remote = _mock_remote(stack, handler)
    with pytest.raises(AuthorizationError) as error:
        await remote.mark_dispatch_started(executor, approved.request_id, request)
    assert error.value.code in {"dispatch_binding", "invalid_response"}


class ForgedStart:
    """Structural adapter delegating to the real client but returning an unbound start."""

    def __init__(self, real):
        self.real = real

    def __getattr__(self, name):
        return getattr(self.real, name)

    async def mark_dispatch_started(self, principal, request_id, request):
        from perennial_authorization_contracts import DispatchStartReceipt

        return DispatchStartReceipt(
            request_id="other",
            execution_id=request.execution_id,
            action_sha256=request.action_sha256,
            dispatch_fence="fence:forged",
            started_at=datetime.now(UTC),
        )


async def test_guard_rejects_an_unbound_start_receipt_before_the_host(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    remote = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, remote, requester)
    request = claim_for(approved)
    host = Host()
    with pytest.raises(EffectUncertain):
        await OperationGuard(ForgedStart(remote), host).execute(
            executor, approved.request_id, request
        )
    assert host.calls == []


async def test_mismatched_claim_response_fails_closed(remote_stack):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack
    requester, executor, _ = await principals(stack)
    real = remote_for(stack, requester_transport, executor_transport, recovery_transport)
    approved = await submit_and_approve(stack, real, requester)
    request = claim_for(approved)

    def handler(request_message: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "request_id": "other",
                "execution_id": request.execution_id,
                "action_sha256": request.action_sha256,
                "state": "claimed",
            },
        )

    remote = _mock_remote(stack, handler)
    with pytest.raises(AuthorizationError) as error:
        await remote.claim(executor, approved.request_id, request)
    assert error.value.code == "claim_binding"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(502, json=[]),
        httpx.Response(502, json="boom"),
        httpx.Response(502, json=None),
        httpx.Response(200, content=b"not-json"),
        httpx.Response(302, headers={"Location": "/elsewhere"}),
    ],
)
async def test_malformed_transport_responses_are_typed(remote_stack, response):
    stack, requester_transport, executor_transport, recovery_transport = remote_stack

    def handler(_: httpx.Request) -> httpx.Response:
        return response

    remote = _mock_remote(stack, handler)
    with pytest.raises(AuthorizationError) as error:
        await remote.get(
            Principal(owner_id="owner_demo", principal_id="x", role="service", scopes={"read"}),
            "approval_demo",
        )
    assert error.value.code in {
        "request_failed",
        "invalid_response",
    }
    assert json.dumps({"code": error.value.code})


async def test_recovery_requires_a_separate_transport(remote_stack):
    stack, requester_transport, executor_transport, _ = remote_stack
    requester, executor, _ = await principals(stack)
    remote = RemoteAuthorizationClient(
        owner_id="owner_demo", requester=requester_transport, executor=executor_transport
    )
    receipt = await remote.submit(requester, stack.action_obj, "remote:norecovery:1")
    with pytest.raises(PermissionError):
        await remote.reconcile_execution(
            executor,
            receipt.request_id,
            ExecutionReceipt(
                execution_id="execution:remote:1",
                request_id=receipt.request_id,
                action_sha256=receipt.action_sha256,
                state="succeeded",
                recorded_at=datetime.now(UTC),
            ),
            proof={"artifact_id": "host:journal:1", "sha256": "1" * 64},
        )
