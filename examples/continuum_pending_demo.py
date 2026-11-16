"""Demonstrate guarded foreground/background accepted work and completion auth."""

from __future__ import annotations

import asyncio
import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from continuum_agent import Completion, ToolPending, ToolResult, ToolSpec
from continuum_authorization_contracts import ExecutionReceipt, content_digest
from continuum_demo_support import ARGUMENT_SCHEMA, setup

from continuum_authorization.adapters.continuum import execution_identity
from continuum_authorization.adapters.continuum_testing import (
    ScriptedModel,
    offline_config,
    offline_worker,
    tool_call,
)
from continuum_authorization.adapters.resolution import ResolutionWorker, SDKRouter


async def run_demo(*, background: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="continuum-pending-demo-", dir=Path.cwd()) as temporary:
        directory = Path(temporary)
        demo = await setup(directory)
        effects = []

        async def effect(arguments, controller):
            effects.append(arguments.copy())
            # This test host has actually accepted the job before returning.
            return ToolPending("demo-job:1", executor_ref="demo-executor:1")

        async def authenticate(request):
            # Fixture only. A real callback consults authenticated transport
            # context and never trusts a self-declared completed_by string.
            return request.completed_by == demo.executor.principal_id

        bridge = demo.bridge(completion_authorizer=authenticate)
        tool = ToolSpec(
            "write_value",
            "Accept a real fixture job.",
            ARGUMENT_SCHEMA,
            effect,
            background_supported=background,
        )
        arguments = {"value": "reviewed pending operation"}
        if background:
            arguments["execution_mode"] = "background"
        model = ScriptedModel(
            [tool_call("write_value", arguments), Completion("Waiting."), Completion("Done.")]
        )
        try:
            async with offline_worker(
                offline_config(directory, background=background),
                model,
                partition=demo.profile.partition,
                profile_revision=demo.profile.profile_revision,
                tools=[bridge.guard_tool(tool)],
                tool_hooks=bridge.hooks(),
            ) as sdk:
                scope = sdk.as_owner(demo.requester.owner_id)
                first = await scope.run("conversation:demo", "Start the reviewed operation.")
                approvals = await demo.approve_pending()
                router = SDKRouter()
                router.register(demo.profile.environment_id, sdk)
                await ResolutionWorker(demo.service, router.scope, worker_id="resolver:demo").run_once()
                waiting = await scope.resume("conversation:demo")
                async with asyncio.timeout(5):
                    while not (jobs := await scope.list_pending_tools("conversation:demo")):
                        await asyncio.sleep(0.01)
                job = jobs[0]
                action = (await demo.service.detail(demo.reviewer, approvals[0].request_id)).action
                receipt = ExecutionReceipt(
                    execution_id="sdk-effect:"
                    + execution_identity(
                        demo.profile.environment_id,
                        demo.executor.owner_id,
                        job.execution_key,
                        action.run.sdk_authorization_request_id,
                    ),
                    request_id=action.request_id,
                    action_sha256=content_digest(action),
                    state="succeeded",
                    recorded_at=datetime.now(UTC),
                )
                acknowledgements = []
                for _ in range(2):
                    acknowledged = await bridge.complete_pending(
                        router,
                        demo.executor,
                        execution_key=job.execution_key,
                        result=ToolResult("Remote job completed."),
                        external_job_id=job.external_job_id,
                        executor_ref=job.executor_ref,
                        receipt=receipt,
                    )
                    acknowledgements.append(acknowledged.status)
                if not background:
                    await scope.resume("conversation:demo")
                async with asyncio.timeout(5):
                    while (
                        final := await scope.get_run_result("conversation:demo", first.run_id)
                    ).status != "completed":
                        await asyncio.sleep(0.01)
                assert len(effects) == 1 and acknowledgements == ["accepted", "duplicate"]
                return {
                    "mode": "background" if background else "foreground",
                    "review_state": first.status,
                    "accepted_sdk_state": waiting.status,
                    "completion_receipts": acknowledgements,
                    "effect_count": len(effects),
                    "final_state": final.status,
                }
        finally:
            await demo.database.dispose()


async def main():
    return [await run_demo(background=False), await run_demo(background=True)]


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=2))
