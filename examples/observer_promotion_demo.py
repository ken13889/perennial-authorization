"""Executable contract-only observer -> indefinite review -> one fake host effect.

Run from the project: python examples/observer_promotion_demo.py
No sockets, production resources or external recipients are used.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from continuum_authorization_contracts import ActionEnvelope, ClaimRequest
from observer_client import ObserverClient

from continuum_authorization.adapters.harness import FakeHarnessExecutor, OperationGuard
from continuum_authorization.api.app import create_app
from continuum_authorization.api.auth import DatabaseTokenBackend
from continuum_authorization.claims.host import MemoryHost
from continuum_authorization.config import Settings
from continuum_authorization.development import initialize_demo
from continuum_authorization.persistence.database import Database
from continuum_authorization.service import AuthorizationService


async def main():
    with TemporaryDirectory(prefix="authorization-observer-") as temporary:
        directory = Path(temporary) / "demo"
        await initialize_demo(directory)
        database = Database(f"sqlite+aiosqlite:///{directory}/authorization.db", allow_sqlite=True)
        host = MemoryHost(
            test_mode=True, revisions={("owner_demo", "test_demo", "demo_service"): "demo_release_1"}
        )
        host.artifacts[("owner_demo", "artifact_demo")] = (directory / "evidence.json").read_bytes()
        service = AuthorizationService(
            database, host=host, cursor_secret=b"disposable-demo-cursor-secret-32-bytes"
        )
        backend = DatabaseTokenBackend(service)
        settings = Settings(
            environment="test",
            database_url=database.url,
            cursor_secret="disposable-demo-cursor-secret-32-bytes",
        )
        application = create_app(service, backend, settings=settings)
        tokens = json.loads((directory / "credentials.json").read_text())
        action = ActionEnvelope.model_validate_json((directory / "action.json").read_text())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://demo",
            headers={"Authorization": "Bearer " + tokens["requester"]},
        ) as client:
            observer = ObserverClient(client)
            proposed = await observer.propose(action, idempotency_key="observer:proposal:demo")
            assert action.review_deadline is None and proposed.state == "pending"
            response = await client.post(
                "/v1/actions/approval_demo/decision",
                headers={"Authorization": "Bearer " + tokens["reviewer"]},
                json={
                    "action_sha256": proposed.action_sha256,
                    "expected_revision": proposed.revision,
                    "decision": "approved",
                    "reason": "Reviewed the exact disposable candidate and retained report.",
                },
            )
            response.raise_for_status()
            decisions, cursor = await observer.decisions()
            observer.verify_approved(action, decisions[0])
            executor = FakeHarnessExecutor(test_mode=True)
            executor.targets[(action.actor.owner_id, action.target_environment, action.target_id)] = (
                action.expected_target_revision
            )
            principal = await backend.authenticate(tokens["executor"])
            result = await OperationGuard(service, executor).execute(
                principal,
                action.request_id,
                ClaimRequest(
                    execution_id="observer:effect:demo",
                    action_sha256=proposed.action_sha256,
                    expected_target_revision=action.expected_target_revision,
                ),
            )
            final = await observer.receipt(action.request_id)
            assert executor.effect_count == 1 and final.execution_state == "succeeded"
            print(
                json.dumps(
                    {
                        "review_deadline": None,
                        "state": final.state,
                        "execution_state": final.execution_state,
                        "actual_fake_effects": executor.effect_count,
                        "decision_feed_checkpoint": bool(cursor),
                        "host_result": result.state,
                    },
                    indent=2,
                )
            )
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
