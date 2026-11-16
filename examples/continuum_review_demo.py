"""Run: python examples/continuum_review_demo.py

Uses the optional, pinned Continuum SDK, a scripted model and disposable databases.
No model request, notification or real external effect is sent.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

from continuum_agent import Completion, ToolSpec
from continuum_demo_support import ARGUMENT_SCHEMA, setup

from continuum_authorization.adapters.continuum_testing import (
    ScriptedModel,
    offline_config,
    offline_worker,
    tool_call,
)
from continuum_authorization.adapters.resolution import ResolutionWorker, SDKRouter


async def run_demo(*, revoke_after_resolution: bool = False) -> dict:
    with tempfile.TemporaryDirectory(prefix="continuum-review-demo-", dir=Path.cwd()) as temporary:
        directory = Path(temporary)
        demo = await setup(directory)
        config = offline_config(directory)
        effects = []

        async def effect(arguments, controller):
            effects.append(arguments.copy())
            return "Retained exact demo result."

        tool = ToolSpec(
            "write_value", "Write the reviewed value in this test fixture.", ARGUMENT_SCHEMA, effect
        )
        bridge = demo.bridge()
        try:
            model = ScriptedModel([tool_call("write_value", {"value": "exactly reviewed"})])
            async with offline_worker(
                config,
                model,
                partition=demo.profile.partition,
                profile_revision=demo.profile.profile_revision,
                tools=[bridge.guard_tool(tool)],
                tool_hooks=bridge.hooks(),
            ) as sdk:
                first = await sdk.as_owner(demo.requester.owner_id).run(
                    "conversation:demo", "Write the value."
                )
                assert first.status == "waiting_authorization" and effects == []

            # Neither worker nor SDK is held open while a human thinks.
            await demo.restart_authorization(directory)
            requests = await demo.approve_pending()
            action = (await demo.service.detail(demo.reviewer, requests[0].request_id)).action
            assert action.review_deadline is None
            bridge = demo.bridge()
            model = ScriptedModel([Completion("The operation was handled.")])
            async with offline_worker(
                config,
                model,
                partition=demo.profile.partition,
                profile_revision=demo.profile.profile_revision,
                tools=[bridge.guard_tool(tool)],
                tool_hooks=bridge.hooks(),
            ) as sdk:
                router = SDKRouter()
                router.register(demo.profile.environment_id, sdk)
                resolution = ResolutionWorker(demo.service, router.scope, worker_id="resolver:demo")
                resolved = await resolution.run_once()
                if revoke_after_resolution:
                    demo.host.revoked.add((demo.executor.owner_id, demo.executor.principal_id))
                link = await demo.service.get_sdk_link(
                    demo.requester.owner_id, demo.profile.environment_id, action.run.execution_key
                )
                await router.resume_runnable(link)
                final = await sdk.as_owner(demo.requester.owner_id).get_run_result(
                    "conversation:demo", first.run_id
                )
                receipt = await demo.service.get(demo.requester, action.request_id)
                expected = 0 if revoke_after_resolution else 1
                assert len(effects) == expected
                tool_results = [item for item in model.requests[-1] if item["role"] == "tool"]
                assert len(tool_results) == 1
                return {
                    "initial_sdk_state": first.status,
                    "review_deadline": None,
                    "authorization_survived_restart": True,
                    "resolution": resolved,
                    "revoked_after_stored_sdk_allow": revoke_after_resolution,
                    "final_sdk_state": final.status,
                    "effect_count": len(effects),
                    "execution_state": receipt.execution_state,
                    "tool_results_in_transcript": len(tool_results),
                }
        finally:
            await demo.database.dispose()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_demo()), indent=2))
