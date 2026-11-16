"""Integration tests against the actual pinned public Continuum SDK surface."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

pytest.importorskip("continuum_agent", reason="Optional pinned Continuum SDK is not installed.")

from adapter_fixtures import ARGUMENT_SCHEMA, adapter_fixture
from continuum_agent import (
    Completion,
    ConfigurationError,
    ToolCompletionRejected,
    ToolContext,
    ToolDecision,
    ToolHooks,
    ToolPending,
    ToolRejected,
    ToolRequest,
    ToolResult,
    ToolSpec,
)
from continuum_authorization_contracts import ExecutionReceipt, content_digest

from continuum_authorization.adapters.continuum import (
    ContinuumBridge,
    SDKProfile,
    ToolBinding,
    compose_before_tool,
    current_dispatch_authorization,
    execution_identity,
    tool_dispatch_schema,
)
from continuum_authorization.adapters.continuum_testing import (
    ScriptedModel,
    offline_config,
    offline_worker,
    tool_call,
)
from continuum_authorization.adapters.resolution import ResolutionWorker, SDKRouter, SDKRoutingError
from continuum_authorization.persistence.database import Database
from continuum_authorization.persistence.models import ResolutionIntent
from continuum_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
from continuum_authorization.service import AuthorizationService

pytestmark = pytest.mark.continuum


@pytest.fixture
async def env(tmp_path):
    now = [datetime.now(UTC)]
    base = await adapter_fixture(tmp_path, clock=lambda: now[0])
    profile = SDKProfile(
        environment_id="sdk:test", partition="authorization:test:v1", profile_revision="authorization:v1"
    )
    binding = ToolBinding(
        name="write_value",
        implementation_sha256="a" * 64,
        arguments_schema=ARGUMENT_SCHEMA,
        target_id="resource:test",
        target_environment="test",
        expected_target_revision="rev:1",
        policy_revision="policy:1",
        requester=base.requester,
        executor=base.executor,
    )
    await base.service.register_schema(
        base.admin,
        SchemaRegistration(
            action_kind="tool.dispatch",
            version="write:v1",
            schema_document=binding.payload_schema,
            description="Run the immutable test write implementation with reviewed arguments.",
        ),
    )
    value = SimpleNamespace(base=base, profile=profile, binding=binding, now=now, directory=tmp_path)
    yield value
    await value.base.database.dispose()


def new_bridge(env, **kwargs):
    return ContinuumBridge(env.base.service, env.profile, [env.binding], clock=lambda: env.now[0], **kwargs)


def spec(handler, *, background=False):
    return ToolSpec(
        name="write_value",
        description="Write an exact reviewed value.",
        arguments=ARGUMENT_SCHEMA,
        handler=handler,
        background_supported=background,
        version="1",
    )


def worker(env, bridge, model, handler, *, config=None, background=False, hooks=None):
    return offline_worker(
        config or offline_config(env.directory, background=background),
        model,
        partition=env.profile.partition,
        profile_revision=env.profile.profile_revision,
        tool_hooks=hooks or bridge.hooks(),
        tools=[bridge.guard_tool(spec(handler, background=background))],
    )


async def resolve(env, sdk, *, wakeup=None):
    router = SDKRouter()
    router.register(env.profile.environment_id, sdk)
    resolution = ResolutionWorker(env.base.service, router.scope, worker_id="resolver:test", wakeup=wakeup)
    return router, await resolution.run_once()


async def approve_pending(env):
    page = await env.base.service.pending(env.base.reviewer)
    for item in page.items:
        await env.base.approve(item.request_id)
    return page.items


async def wait_until(predicate, *, timeout=5):
    async with asyncio.timeout(timeout):
        while not await predicate():
            await asyncio.sleep(0.01)


async def test_real_sdk_restart_nonexpiring_review_then_single_guarded_result(env):
    calls = []

    async def effect(arguments, controller):
        current = current_dispatch_authorization()
        assert current.action.payload["arguments"] == arguments
        assert current.claim.action_sha256 == content_digest(current.action)
        assert current.dispatch_token.startswith("fence:")
        calls.append(arguments.copy())
        return ToolResult("exact effect completed")

    bridge = new_bridge(env)
    first_model = ScriptedModel([tool_call("write_value", {"value": "reviewed value"})])
    async with worker(env, bridge, first_model, effect) as sdk:
        first = await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write a value.")
        assert first.status == "waiting_authorization" and calls == []
        stored = (await env.base.service.pending(env.base.reviewer)).items[0]
        action = (await env.base.service.detail(env.base.reviewer, stored.request_id)).action
        assert action.payload["arguments"] == {"value": "reviewed value"}
        assert action.review_deadline is None

    # New SQLAlchemy engine and new SDK worker model independent process restarts.
    await env.base.database.dispose()
    env.now[0] += timedelta(days=366)
    env.base.database = Database(
        "sqlite+aiosqlite:///" + str(env.directory / "authorization.db"), allow_sqlite=True
    )
    await env.base.database.check_ready()
    env.base.service = AuthorizationService(
        env.base.database,
        host=env.base.host,
        clock=lambda: env.now[0],
        cursor_secret=b"adapter-test-cursor-secret-32bytes",
    )
    assert (await env.base.service.get(env.base.requester, stored.request_id)).state == "pending"
    await env.base.approve(stored.request_id)
    resumed_model = ScriptedModel([Completion("The exact reviewed action completed.")])
    bridge = new_bridge(env)
    async with worker(env, bridge, resumed_model, effect) as sdk:
        wakeups = []

        async def wake(link):
            wakeups.append(link["request_id"])

        router, counts = await resolve(env, sdk, wakeup=wake)
        assert counts == {"applied": 1} and wakeups == [stored.request_id]
        link = await env.base.service.get_sdk_link(
            env.base.requester.owner_id, env.profile.environment_id, action.run.execution_key
        )
        assert await router.resume_runnable(link)
        done = await sdk.as_owner(env.base.requester.owner_id).get_run_result(
            "conversation:test", first.run_id
        )
        assert done.status == "completed"
        tool_messages = [message for message in resumed_model.requests[0] if message["role"] == "tool"]
        assert len(tool_messages) == 1 and "exact effect completed" in tool_messages[0]["content"]
        assert calls == [{"value": "reviewed value"}]
        assert (
            await env.base.service.get(env.base.requester, stored.request_id)
        ).execution_state == "succeeded"
    with pytest.raises(RuntimeError, match="No guarded effect"):
        current_dispatch_authorization()


async def test_revocation_after_stored_sdk_allow_blocks_actual_handler(env):
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "must not run"

    model = ScriptedModel([tool_call("write_value", {"value": "x"}), Completion("The operation is blocked.")])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        first = await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        assert first.status == "waiting_authorization"
        pending = await approve_pending(env)
        _, counts = await resolve(env, sdk)
        assert counts == {"applied": 1}
        env.base.host.revoked.add((env.base.executor.owner_id, env.base.executor.principal_id))
        done = await sdk.as_owner(env.base.requester.owner_id).resume("conversation:test")
        assert done.status == "completed" and calls == []
        assert (await env.base.service.get(env.base.requester, pending[0].request_id)).state == "approved"
        assert any(
            "DispatchBlocked" in message.get("content", "")
            for message in model.requests[-1]
            if message["role"] == "tool"
        )


async def test_early_decision_retries_until_sdk_commits_defer(env):
    bridge = new_bridge(env)
    calls, early_counts = [], []
    holder = {}

    async def effect(arguments, controller):
        calls.append(arguments)
        return "done"

    async def before(request):
        decision = await bridge.before_tool(request)
        assert decision.kind == "defer"
        await env.base.approve(decision.metadata["approval_action_id"])
        _, counts = await resolve(env, holder["sdk"])
        early_counts.append(counts)
        return decision

    model = ScriptedModel([tool_call("write_value", {"value": "early"}), Completion("done")])
    async with worker(env, bridge, model, effect, hooks=ToolHooks(before_tool=before)) as sdk:
        holder["sdk"] = sdk
        first = await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        assert first.status == "waiting_authorization" and early_counts == [{"pending": 1}]
        assert calls == []
        env.now[0] += timedelta(seconds=6)
        _, counts = await resolve(env, sdk)
        assert counts == {"applied": 1}
        assert (
            await sdk.as_owner(env.base.requester.owner_id).resume("conversation:test")
        ).status == "completed"
        assert len(calls) == 1


async def test_resolution_ack_loss_replays_same_sdk_decision(env, monkeypatch):
    async def effect(arguments, controller):
        return "done"

    model = ScriptedModel([tool_call("write_value", {"value": "x"}), Completion("done")])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        await approve_pending(env)
        original = env.base.service.finish_resolution_intent
        failed = False

        async def lose_ack(*args, **kwargs):
            nonlocal failed
            if kwargs["state"] == "applied" and not failed:
                failed = True
                raise ConnectionError("simulated worker death after SDK resolution")
            return await original(*args, **kwargs)

        monkeypatch.setattr(env.base.service, "finish_resolution_intent", lose_ack)
        _, counts = await resolve(env, sdk)
        assert counts == {"pending": 1}
        env.now[0] += timedelta(seconds=6)
        _, counts = await resolve(env, sdk)
        assert counts == {"applied": 1}
        async with env.base.database.sessions() as session:
            row = await session.scalar(select(ResolutionIntent))
            assert row.payload["receipt"]["status"] == "duplicate"
        assert (
            await sdk.as_owner(env.base.requester.owner_id).resume("conversation:test")
        ).status == "completed"


async def test_cancelled_sdk_run_does_not_resurrect_on_late_approval(env):
    calls, wakes = [], []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "must not run"

    model = ScriptedModel([tool_call("write_value", {"value": "x"})])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        scope = sdk.as_owner(env.base.requester.owner_id)
        first = await scope.run("conversation:test", "Write.")
        await scope.cancel("conversation:test", reason="Test cancellation before human decision.")
        await approve_pending(env)

        async def wake(link):
            wakes.append(link)

        _, counts = await resolve(env, sdk, wakeup=wake)
        assert counts == {"late_ignored": 1} and wakes == [] and calls == []
        assert not (await scope.pending_work("conversation:test")).runnable
        assert (await scope.get_run_result("conversation:test", first.run_id)).status == "cancelled"


async def test_local_hook_commit_then_failure_is_visible_orphan(env):
    bridge = new_bridge(env)
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "must not run"

    async def before(request):
        await bridge.before_tool(request)
        raise RuntimeError("simulated failure after local durable commit")

    model = ScriptedModel([tool_call("write_value", {"value": "x"}), Completion("blocked")])
    async with worker(env, bridge, model, effect, hooks=ToolHooks(before_tool=before)) as sdk:
        done = await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        assert done.status == "completed" and calls == []
        await approve_pending(env)
        _, counts = await resolve(env, sdk)
        assert counts == {"orphan": 1}


async def test_opposite_sdk_decision_is_audited_conflict(env):
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "must not run"

    model = ScriptedModel([tool_call("write_value", {"value": "x"}), Completion("blocked")])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        scope = sdk.as_owner(env.base.requester.owner_id)
        first = await scope.run("conversation:test", "Write.")
        await scope.resolve_authorization(
            "conversation:test", first.waiting_on[0], "deny", decided_by="host:test"
        )
        await approve_pending(env)
        _, counts = await resolve(env, sdk)
        assert counts == {"conflict": 1}
        await scope.resume("conversation:test")
        assert calls == []


@pytest.mark.parametrize("background", [False, True])
async def test_real_pending_job_retains_completion_authorization(env, background):
    calls = []
    permit_existing_gate = [False]

    async def authenticate_completion(request):
        # This test fixture stands in for an already authenticated transport.
        return request.completed_by == env.base.executor.principal_id

    async def existing_completion_gate(request):
        return permit_existing_gate[0]

    async def effect(arguments, controller):
        calls.append(arguments.copy())
        return ToolPending("external-job:test", executor_ref="fixture-executor:test")

    bridge = new_bridge(env, completion_authorizer=authenticate_completion)
    hooks = bridge.hooks(ToolHooks(authorize_completion=existing_completion_gate))
    arguments = {"value": "accepted remote work"}
    if background:
        arguments["execution_mode"] = "background"
    model = ScriptedModel([tool_call("write_value", arguments), Completion("waiting"), Completion("done")])
    async with worker(env, bridge, model, effect, background=background, hooks=hooks) as sdk:
        scope = sdk.as_owner(env.base.requester.owner_id)
        first = await scope.run("conversation:test", "Write.")
        assert first.status == "waiting_authorization"
        pending = await approve_pending(env)
        router, _ = await resolve(env, sdk)
        result = await scope.resume("conversation:test")
        assert result.status in {"waiting_tool", "paused"}

        async def accepted():
            return bool(await scope.list_pending_tools("conversation:test"))

        await wait_until(accepted)
        job = (await scope.list_pending_tools("conversation:test"))[0]
        assert job.blocking is not background
        assert calls == [{"value": "accepted remote work"}]
        with pytest.raises(ToolCompletionRejected):
            await scope.submit_tool_result(
                "conversation:test",
                execution_key=job.execution_key,
                result="done",
                external_job_id=job.external_job_id,
                executor_ref=job.executor_ref,
                completed_by="intruder:test",
            )
        with pytest.raises(ToolCompletionRejected):
            await scope.submit_tool_result(
                "conversation:test",
                execution_key=job.execution_key,
                result="done",
                external_job_id=job.external_job_id,
                executor_ref=job.executor_ref,
                completed_by=env.base.executor.principal_id,
            )
        permit_existing_gate[0] = True
        action = (await env.base.service.detail(env.base.reviewer, pending[0].request_id)).action
        receipt = ExecutionReceipt(
            execution_id="sdk-effect:"
            + execution_identity(
                env.profile.environment_id,
                env.base.executor.owner_id,
                job.execution_key,
                action.run.sdk_authorization_request_id,
            ),
            request_id=action.request_id,
            action_sha256=content_digest(action),
            state="succeeded",
            recorded_at=env.now[0],
        )
        with pytest.raises(SDKRoutingError, match="original SDK environment"):
            await bridge.complete_pending(
                SDKRouter(),
                env.base.executor,
                execution_key=job.execution_key,
                result=ToolResult("remote result completed"),
                external_job_id=job.external_job_id,
                executor_ref=job.executor_ref,
                receipt=receipt,
            )
        for expected_status in ("accepted", "duplicate"):
            accepted_receipt = await bridge.complete_pending(
                router,
                env.base.executor,
                execution_key=job.execution_key,
                result=ToolResult("remote result completed"),
                external_job_id=job.external_job_id,
                executor_ref=job.executor_ref,
                receipt=receipt,
            )
            assert accepted_receipt.status == expected_status
        if not background:
            assert (await scope.resume("conversation:test")).status == "completed"
        else:

            async def completed():
                return (await scope.get_run_result("conversation:test", first.run_id)).status == "completed"

            await wait_until(completed)
        assert len(calls) == 1
        assert (
            await env.base.service.get(env.base.requester, action.request_id)
        ).execution_state == "succeeded"
        assert any("remote result completed" in str(messages) for messages in model.requests)


async def test_batched_tools_keep_separate_approval_and_execution_keys(env):
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments["value"])
        return "done " + arguments["value"]

    first = tool_call("write_value", {"value": "one"}, "call-1")
    second = tool_call("write_value", {"value": "two"}, "call-2")
    batch = Completion("", "", first.tool_calls + second.tool_calls, "tool_calls")
    model = ScriptedModel([batch, Completion("done")])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        blocked = await sdk.as_owner(env.base.requester.owner_id).run(
            "conversation:test", "Write both values."
        )
        assert blocked.status == "waiting_authorization"
        first_pending = await approve_pending(env)
        assert len(first_pending) == 1
        assert (await resolve(env, sdk))[1] == {"applied": 1}
        assert (
            await sdk.as_owner(env.base.requester.owner_id).resume("conversation:test")
        ).status == "waiting_authorization"
        assert calls == ["one"]
        second_pending = await approve_pending(env)
        assert len(second_pending) == 1
        assert first_pending[0].request_id != second_pending[0].request_id
        assert (await resolve(env, sdk))[1] == {"applied": 1}
        assert (
            await sdk.as_owner(env.base.requester.owner_id).resume("conversation:test")
        ).status == "completed"
        assert calls == ["one", "two"]


async def test_composed_hooks_preserve_deny_and_refuse_two_review_authorities():
    request = SimpleNamespace()

    async def allow(_):
        return ToolDecision.allow()

    async def defer(_):
        return ToolDecision.defer("review")

    async def deny(_):
        return ToolDecision.deny("resource denied")

    assert (await compose_before_tool(allow, defer)(request)).kind == "defer"
    assert (await compose_before_tool(defer, deny)(request)).reason == "resource denied"
    assert (await compose_before_tool(defer, defer)(request)).code == "ReviewGateConflict"


async def test_changed_arguments_and_profile_refused_at_actual_dispatch(env):
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "must not run"

    request = ToolRequest(
        conversation_id="conversation:test",
        run_id="run:test",
        tool_call_id="call:test",
        tool_name="write_value",
        arguments={"value": "reviewed"},
        execution_key="execution:test",
        execution_mode="foreground",
        message_id=1,
        attempt=1,
        correlation_id=None,
        identity=None,
        authorization_request_id="auth:test",
        owner_id=env.base.requester.owner_id,
    )
    bridge = new_bridge(env)
    deferred = await bridge.before_tool(request)
    await env.base.approve(deferred.metadata["approval_action_id"])
    context = ToolContext(
        "conversation:test",
        "run:test",
        1,
        "call:test",
        "execution:test",
        owner_id=env.base.requester.owner_id,
    )
    guarded = bridge.guard_tool(spec(effect))
    assert isinstance(await guarded.handler({"value": "different"}, None, context), ToolRejected)
    changed = ContinuumBridge(
        env.base.service, env.profile.model_copy(update={"profile_revision": "revision:2"}), [env.binding]
    )
    assert isinstance(
        await changed.guard_tool(spec(effect)).handler({"value": "reviewed"}, None, context), ToolRejected
    )
    assert calls == []


async def test_changed_tool_binding_requires_new_sdk_partition(env):
    async def effect(arguments, controller):
        return "must not run"

    async with worker(
        env, new_bridge(env), ScriptedModel([tool_call("write_value", {"value": "x"})]), effect
    ) as sdk:
        assert (
            await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        ).status == "waiting_authorization"
    env.binding = env.binding.model_copy(update={"implementation_sha256": "b" * 64})
    with pytest.raises(ConfigurationError, match="different profile"):
        async with worker(env, new_bridge(env), ScriptedModel([Completion("blocked")]), effect):
            pytest.fail("Changed implementation must not enter the old SDK partition.")


async def test_local_allow_has_guard_and_no_spurious_resolution_intent(env):
    await env.base.service.register_policy(
        env.base.admin,
        PolicyDefinition(
            revision="policy:allow",
            rules=(
                PolicyRule(
                    rule_id="allow:test", effect="allow", reason="Explicitly permitted isolated operation."
                ),
            ),
        ),
    )
    env.binding = env.binding.model_copy(update={"policy_revision": "policy:allow"})
    calls = []

    async def effect(arguments, controller):
        calls.append(arguments)
        return "done"

    model = ScriptedModel([tool_call("write_value", {"value": "allowed"}), Completion("done")])
    async with worker(env, new_bridge(env), model, effect) as sdk:
        assert (
            await sdk.as_owner(env.base.requester.owner_id).run("conversation:test", "Write.")
        ).status == "completed"
        assert len(calls) == 1
        assert (await resolve(env, sdk))[1] == {}


def test_nested_argument_refs_remain_local_and_correctly_rebased():
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "inner": {"$ref": "#/$defs/Inner", "description": "Nested object."},
        },
        "$defs": {"Inner": {"type": "object", "additionalProperties": False, "properties": {}}},
    }
    wrapped = tool_dispatch_schema("nested", "a" * 64, schema)
    assert (
        wrapped["properties"]["arguments"]["properties"]["inner"]["$ref"]
        == "#/properties/arguments/$defs/Inner"
    )
