"""Protocol contract and durable retry tests; no live AAP service is contacted."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
import pytest
import pytest_asyncio
import yaml
from jsonschema import Draft202012Validator
from perennial_authorization_contracts import (
    ActionEnvelope,
    ClaimRequest,
    ExecutionReceipt,
    OperationContext,
    content_digest,
)
from pydantic import ValidationError

from perennial_authorization.persistence.database import Database
from perennial_authorization.providers import (
    AAPBinding,
    AAPClient,
    AAPProvider,
    ProviderError,
    ProviderJournal,
)
from perennial_authorization.providers.models import (
    AAP_OPENAPI_SHA256,
    ApprovalRequest,
    Decision,
)

ROOT = Path(__file__).parents[1]
INSTANCE = UUID("b29a43a7-1949-4b9f-9d61-b7ae66f85d31")
UPSTREAM = UUID("7ab8c8ec-7b2d-4fd6-9b52-752f9515eb71")


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


class Clock:
    def __init__(self):
        self.value = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.value


class AAPFixture:
    def __init__(self, clock):
        self.clock = clock
        self.body = None
        self.create_key = None
        self.consume_key = None
        self.calls = []
        self.lose_consume_once = False
        self.lose_create_once = False
        self.advance_after_consume = False
        self.unavailable = False
        self.retry_after = "12"
        self.on_create = None

    def error(self, status, code):
        return httpx.Response(
            status,
            headers={"Retry-After": self.retry_after} if status == 503 else {},
            json={
                "error": {
                    "type": "conflict",
                    "code": code,
                    "message": "Safe fixture error",
                    "request_id": str(UPSTREAM),
                }
            },
        )

    def approve(self):
        self.body["status"] = "approved"
        self.body["decision"] = {
            "status": "approved",
            "decided_at": iso(self.clock()),
            "expires_at": iso(self.clock() + timedelta(minutes=2)),
            "note": "Exact proposal approved",
        }

    async def __call__(self, request):
        assert request.headers["Authorization"] == "Bearer test-instance-token"
        self.calls.append((request.method, request.url.path, dict(request.headers), request.content))
        if self.unavailable:
            return self.error(503, "temporarily_unavailable")
        if request.method == "POST" and request.url.path == "/v1/requests":
            data = json.loads(request.content)
            key = request.headers["Idempotency-Key"]
            if self.body is None:
                self.create_key = key
                self.body = {
                    **data,
                    "id": str(UPSTREAM),
                    "status": "pending",
                    "created_at": iso(self.clock()),
                    "deadline_at": iso(self.clock() + timedelta(seconds=int(data["timeout"][:-1]))),
                }
            elif key != self.create_key or data != {k: self.body[k] for k in data}:
                return self.error(409, "idempotency_conflict")
            if self.on_create is not None:
                callback, self.on_create = self.on_create, None
                await callback()
            if self.lose_create_once:
                self.lose_create_once = False
                raise httpx.ReadTimeout("lost create acknowledgement", request=request)
            return httpx.Response(201, json=self.body)
        if request.url.path == f"/v1/requests/{UPSTREAM}" and request.method == "GET":
            return httpx.Response(200, json=self.body)
        if request.url.path == f"/v1/requests/{UPSTREAM}" and request.method == "DELETE":
            if self.body["status"] not in {"pending", "cancelled"}:
                return self.error(409, "already_terminal")
            self.body["status"] = "cancelled"
            self.body["decision"] = {"status": "cancelled", "decided_at": iso(self.clock())}
            return httpx.Response(200, json=self.body)
        if request.url.path == f"/v1/requests/{UPSTREAM}/consume":
            assert request.method == "POST" and request.content == b""
            key = request.headers["Idempotency-Key"]
            if self.consume_key is not None and self.consume_key != key:
                return self.error(409, "already_consumed")
            if self.consume_key is None:
                if self.clock() >= datetime.fromisoformat(self.body["decision"]["expires_at"]):
                    return self.error(409, "approval_expired")
                self.consume_key = key
                self.body["consumption"] = {"consumed_at": iso(self.clock())}
            if self.lose_consume_once:
                self.lose_consume_once = False
                raise httpx.ReadTimeout("lost consume acknowledgement", request=request)
            if self.advance_after_consume:
                self.clock.value += timedelta(minutes=3)
            return httpx.Response(200, json=self.body)
        if request.url.path == f"/v1/requests/{UPSTREAM}/outcome":
            data = json.loads(request.content)
            self.body["consumption"]["outcome"] = {**data, "reported_at": iso(self.clock())}
            return httpx.Response(200, json=self.body)
        raise AssertionError(f"Unexpected AAP endpoint {request.method} {request.url.path}")


@pytest_asyncio.fixture
async def setup_aap(tmp_path):
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'provider.db'}", allow_sqlite=True)
    await database.migrate()
    clock = Clock()
    action = ActionEnvelope.model_validate_json(
        (ROOT / "packages/contracts/examples/tool_action.json").read_bytes()
    )
    action = action.model_copy(update={"review_deadline": clock() + timedelta(hours=1)})
    context = OperationContext(
        operation_id=action.request_id, idempotency_key="submit-1", actor=action.actor, run=action.run
    )
    fixture = AAPFixture(clock)
    async with httpx.AsyncClient(transport=httpx.MockTransport(fixture)) as client:
        api = AAPClient("https://aap.example.test", "test-instance-token", client=client)
        journal = ProviderJournal(database)
        provider = AAPProvider(
            AAPBinding(action.actor.owner_id, "withhuman", INSTANCE), api, journal, clock=clock
        )
        yield database, clock, action, context, fixture, provider
    await database.dispose()


def claim_for(action, execution_id="effect:one"):
    return ClaimRequest(
        execution_id=execution_id,
        action_sha256=content_digest(action),
        expected_target_revision=action.expected_target_revision,
    )


def test_pinned_openapi_integrity_and_models():
    path = ROOT / "src/perennial_authorization/providers/aap_openapi.yaml"
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == AAP_OPENAPI_SHA256
    spec = yaml.safe_load(data)
    assert "delete" in spec["paths"]["/v1/requests/{id}"]
    assert "/v1/requests/{id}/cancel" not in spec["paths"]
    for name in (
        "PendingRequest",
        "ApprovedRequest",
        "ConsumedRequest",
        "ReportedRequest",
        "CancelledRequest",
    ):
        example = spec["components"]["examples"][name]["value"]
        model = ApprovalRequest.model_validate(example)
        schema = {"$ref": "#/components/schemas/ApprovalRequest", "components": spec["components"]}
        Draft202012Validator(schema).validate(model.wire())
        assert model.wire() == example


@pytest.mark.parametrize(
    "patch",
    [
        {"status": "approved", "decided_at": "2026-11-15T12:00:00Z"},
        {
            "status": "approved",
            "decided_at": "2026-11-15T12:00:00+00:00",
            "expires_at": "2026-11-15T12:10:00Z",
        },
        {"status": "denied", "decided_at": "2026-11-15T12:00:00Z", "expires_at": "2026-11-15T12:10:00Z"},
        {"status": "denied", "decided_at": "2026-11-15T12:00:00Z", "note": None},
    ],
)
def test_aap_decision_strict_validation(patch):
    with pytest.raises(ValidationError):
        Decision.model_validate(patch)


async def test_unlimited_rejected_before_submission(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    with pytest.raises(ProviderError, match="explicitly finite"):
        await provider.submit(context, action.model_copy(update={"review_deadline": None}))
    assert fixture.calls == []
    assert (await provider.capabilities()).supports_nonexpiring_review is False


async def test_submission_lost_response_preserves_exact_timeout_and_key_after_restart(setup_aap):
    database, clock, action, context, fixture, provider = setup_aap
    fixture.lose_create_once = True
    with pytest.raises(ProviderError) as error:
        await provider.submit(context, action)
    assert error.value.retryable
    first = await provider.journal.get(action.actor.owner_id, action.request_id)
    clock.value += timedelta(minutes=10)
    restarted = AAPProvider(provider.binding, provider.client, ProviderJournal(database), clock=clock)
    result = await restarted.submit(context, action)
    assert result.state == "pending"
    second = await restarted.journal.get(action.actor.owner_id, action.request_id)
    assert first.request_body == second.request_body
    assert first.idempotency_key == second.idempotency_key == fixture.create_key
    assert second.upstream_request_id == str(UPSTREAM)
    assert fixture.body["arguments"] == action.model_dump(mode="json")


async def test_changed_action_and_wrong_owner_are_rejected(setup_aap):
    _, _, action, context, _, provider = setup_aap
    await provider.submit(context, action)
    with pytest.raises(ProviderError) as error:
        await provider.submit(context, action.model_copy(update={"target_environment": "production"}))
    assert error.value.status == 409
    forged = context.model_copy(
        update={"actor": context.actor.model_copy(update={"owner_id": "another-owner"})}
    )
    with pytest.raises(ProviderError) as error:
        await provider.fetch(forged, action.request_id)
    assert error.value.status == 403


async def test_fetch_detects_changed_remote_arguments(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.body["arguments"]["target_id"] = "different-target"
    with pytest.raises(ProviderError) as error:
        await provider.fetch(context, action.request_id)
    assert error.value.status == 409


async def test_cancel_uses_official_delete_and_terminal_race_preserves_approval(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    receipt = await provider.cancel(context, action.request_id)
    assert receipt.state == "approved"
    assert any(method == "DELETE" for method, *_ in fixture.calls)
    assert all(not path.endswith("/cancel") for _, path, *_ in fixture.calls)


async def test_pending_cancel_returns_cancelled(setup_aap):
    _, _, action, context, _, provider = setup_aap
    await provider.submit(context, action)
    assert (await provider.cancel(context, action.request_id)).state == "cancelled"


async def test_consume_is_same_attempt_idempotent_and_other_attempt_conflicts(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    receipt = await provider.prepare_execution(context, claim_for(action))
    replay = await provider.prepare_execution(context, claim_for(action))
    assert receipt == replay
    assert receipt.state == "claimed"
    with pytest.raises(ProviderError) as error:
        await provider.prepare_execution(context, claim_for(action, "effect:other"))
    assert error.value.status == 409
    consume_keys = [
        headers["idempotency-key"] for _, path, headers, _ in fixture.calls if path.endswith("/consume")
    ]
    assert len(set(consume_keys)) == 1


async def test_concurrent_consumers_have_only_one_execution_identity(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    results = await asyncio.gather(
        *(provider.prepare_execution(context, claim_for(action, f"attempt:{i}")) for i in range(5)),
        return_exceptions=True,
    )
    assert sum(not isinstance(value, BaseException) for value in results) == 1
    assert fixture.consume_key is not None


async def test_consume_lost_ack_reuses_key_without_new_attempt(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    fixture.lose_consume_once = True
    with pytest.raises(ProviderError) as error:
        await provider.prepare_execution(context, claim_for(action))
    assert error.value.retryable
    row = await provider.journal.get(action.actor.owner_id, action.request_id)
    assert row.state == "consume_uncertain"
    receipt = await provider.prepare_execution(context, claim_for(action))
    assert receipt.state == "claimed"
    assert fixture.consume_key == row.consume_key


async def test_expired_approval_never_starts_even_if_consumption_can_be_reconciled(setup_aap):
    _, clock, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    fixture.lose_consume_once = True
    with pytest.raises(ProviderError):
        await provider.prepare_execution(context, claim_for(action))
    clock.value += timedelta(minutes=3)
    before = len(fixture.calls)
    with pytest.raises(ProviderError) as error:
        await provider.prepare_execution(context, claim_for(action))
    assert error.value.code == "execution_approval_expired"
    assert not any(path.endswith("/consume") for _, path, *_ in fixture.calls[before:])
    reconciled = await provider.reconcile_consumption(context, action.request_id, "effect:one")
    assert reconciled.state == "consumed"
    with pytest.raises(ProviderError) as error:
        await provider.assert_start_allowed(context, action.request_id, "effect:one")
    assert error.value.code == "execution_approval_expired"


async def test_deadline_checked_again_after_successful_consume(setup_aap):
    _, _, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    fixture.advance_after_consume = True
    with pytest.raises(ProviderError) as error:
        await provider.prepare_execution(context, claim_for(action))
    assert error.value.code == "execution_approval_expired"


async def test_uncertain_outcome_never_reported_as_failed(setup_aap):
    _, clock, action, context, fixture, provider = setup_aap
    await provider.submit(context, action)
    fixture.approve()
    await provider.prepare_execution(context, claim_for(action))
    receipt = ExecutionReceipt(
        request_id=action.request_id,
        execution_id="effect:one",
        action_sha256=content_digest(action),
        state="uncertain",
        recorded_at=clock(),
    )
    await provider.report_execution(context, receipt)
    assert not any(path.endswith("/outcome") for _, path, *_ in fixture.calls)
    await provider.report_execution(context, receipt.model_copy(update={"state": "succeeded"}))
    assert fixture.body["consumption"]["outcome"]["status"] == "succeeded"


@pytest.mark.parametrize(
    "status,retryable", [(401, False), (403, False), (409, False), (429, True), (503, True)]
)
async def test_http_errors_are_safe_and_retry_after_preserved(status, retryable):
    async def reply(request):
        return httpx.Response(
            status,
            headers={"Retry-After": "12"},
            json={
                "error": {
                    "type": "dependency",
                    "code": "provider_test_error",
                    "message": "private SQL token=secret",
                    "request_id": str(UPSTREAM),
                }
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
        provider = AAPClient("https://aap.example.test", "hidden-secret", client=client)
        with pytest.raises(ProviderError) as error:
            await provider.fetch(UPSTREAM)
        assert error.value.retryable is retryable
        assert error.value.retry_after == 12
        assert "secret" not in str(error.value)
        assert "SQL" not in str(error.value)


async def test_oversized_provider_response_is_rejected():
    async def reply(request):
        return httpx.Response(200, content=b"x" * 4096)

    async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
        provider = AAPClient("https://aap.example.test", "token", client=client, max_response_bytes=1024)
        with pytest.raises(ProviderError) as error:
            await provider.fetch(UPSTREAM)
        assert error.value.code == "provider_response_too_large"


async def configure_core(setup_aap):
    from perennial_authorization.claims.host import MemoryHost
    from perennial_authorization.identity import Principal, ResourceGrant
    from perennial_authorization.persistence.models import ProviderInstance
    from perennial_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration
    from perennial_authorization.providers.registry import ProviderRuntime
    from perennial_authorization.service import AuthorizationService

    database, clock, original, context, fixture, provider = setup_aap
    host = MemoryHost(
        test_mode=True,
        revisions={(original.actor.owner_id, original.target_environment, original.target_id): None},
    )
    service = AuthorizationService(database, host=host, clock=clock, cursor_secret=b"c" * 32)
    admin = Principal(
        owner_id=original.actor.owner_id,
        principal_id="admin",
        role="human",
        scopes=frozenset({"admin", "read"}),
    )
    requester = Principal(**original.actor.model_dump(), scopes=frozenset({"submit", "read", "execute"}))
    await service.bootstrap_principal(admin)
    await service.register_principal(admin, requester)
    await service.set_grant(
        admin,
        ResourceGrant(
            grant_id="grant:requester",
            principal_id=requester.principal_id,
            operations=frozenset({"submit", "execute", "read"}),
            action_kinds=frozenset({original.action_kind}),
            target_ids=frozenset({original.target_id}),
            environments=frozenset({original.target_environment}),
        ),
    )
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["message"],
        "properties": {"message": {"type": "string", "description": "Exact message"}},
    }
    digest = await service.register_schema(
        admin,
        SchemaRegistration(
            action_kind=original.action_kind,
            version="1",
            schema_document=schema,
            description="Finite AAP test operation",
        ),
    )
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision=original.policy_revision,
            rules=(
                PolicyRule(
                    rule_id="finite-review",
                    effect="review",
                    reason="Explicit AAP finite review",
                    provider_id="withhuman",
                ),
            ),
        ),
    )
    action = original.model_copy(
        update={"payload": {"message": "exact value"}, "payload_schema_sha256": digest, "evidence": ()}
    )
    async with database.transaction(action.actor.owner_id) as session:
        session.add(
            ProviderInstance(
                owner_id=action.actor.owner_id,
                provider_id="withhuman",
                instance_id=str(INSTANCE),
                credential_ref="test:credential",
                base_url=provider.client.base_url,
                capabilities=(await provider.capabilities()).model_dump(mode="json"),
                config={},
                enabled=True,
            )
        )
    await service.submit(requester, action, "request:1", provider_id="withhuman")
    provider.confirm_consumption = service.confirm_provider_consumption
    runtime = ProviderRuntime(service, database)
    runtime.register(provider)
    return service, runtime, admin, requester, action


async def test_runtime_polling_recovers_missed_notification_and_guards_external_claim(setup_aap):
    from perennial_authorization.errors import AuthorizationError

    database, _, _, _, fixture, _ = setup_aap
    service, runtime, admin, requester, action = await configure_core(setup_aap)
    await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    assert (await service.get(requester, action.request_id)).state == "pending"
    fixture.approve()
    result = await runtime.poll_owner(action.actor.owner_id, "withhuman")
    assert result.processed == 1 and not result.errors
    assert (await service.get(requester, action.request_id)).state == "approved"
    assert await runtime.journal.pending(action.actor.owner_id, "withhuman") == []
    claim = claim_for(action)
    assert (await service.claim(requester, action.request_id, claim)).state == "prepared"
    with pytest.raises(AuthorizationError) as error:
        await service.check_dispatch(requester, action.request_id, claim)
    assert error.value.code == "claim_not_ready"
    detail = await service.detail(requester, action.request_id)
    reference = await runtime.prepare_for_guard(requester, detail, claim)
    assert reference.startswith("aap:")
    assert (await service.check_dispatch(requester, action.request_id, claim)).state == "claimed"
    from perennial_authorization.persistence.models import ProviderInstance

    async with database.transaction(action.actor.owner_id) as session:
        row = await session.get(ProviderInstance, (action.actor.owner_id, "withhuman"))
        row.enabled = False
    with pytest.raises(AuthorizationError):
        await service.check_dispatch(requester, action.request_id, claim)


async def test_runtime_early_callback_is_retained_and_resolves_after_create_replay(setup_aap):
    import base64
    import hmac
    from uuid import uuid4

    from pydantic import SecretStr

    from perennial_authorization.persistence.models import NotificationInbox
    from perennial_authorization.providers.registry import CallbackRegistration

    database, _, _, _, fixture, _ = setup_aap
    service, runtime, _, requester, action = await configure_core(setup_aap)
    fixture.lose_create_once = True
    with pytest.raises(ProviderError):
        await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    fixture.approve()
    key = b"s" * 32
    registration = CallbackRegistration(
        str(uuid4()),
        action.actor.owner_id,
        "withhuman",
        uuid4(),
        (SecretStr("whsec_" + base64.b64encode(key).decode()),),
        INSTANCE,
    )
    runtime.register(runtime._providers[(action.actor.owner_id, "withhuman")], callback=registration)
    payload = {
        "id": str(uuid4()),
        "type": "request.resolved",
        "instance_id": str(INSTANCE),
        "request_id": str(UPSTREAM),
        "created_at": fixture.body["decision"]["decided_at"],
    }
    raw = json.dumps(payload).encode()
    timestamp = str(int(datetime.now(UTC).timestamp()))
    signed = payload["id"].encode() + b"." + timestamp.encode() + b"." + raw
    headers = {
        "webhook-id": payload["id"],
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(hmac.digest(key, signed, "sha256")).decode(),
    }
    assert await runtime.callback_handler(registration.route_id, headers, raw) == {
        "accepted": True,
        "duplicate": False,
    }
    assert await runtime.callback_handler(registration.route_id, headers, raw) == {
        "accepted": True,
        "duplicate": True,
    }
    with pytest.raises(ProviderError) as error:
        await runtime.process_notification(action.actor.owner_id, "withhuman", payload["id"])
    assert error.value.retryable and error.value.code == "provider_mapping_pending"
    await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    await runtime.process_notification(action.actor.owner_id, "withhuman", payload["id"])
    assert (await service.get(requester, action.request_id)).state == "approved"
    async with database.sessions() as session:
        inbox = await session.get(NotificationInbox, (action.actor.owner_id, "withhuman", payload["id"]))
        assert inbox.processed


async def guarded_fixture(setup_aap):
    from perennial_authorization.adapters.harness import FakeHarnessExecutor, OperationGuard

    service, runtime, _, requester, action = await configure_core(setup_aap)
    await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    setup_aap[4].approve()
    await runtime.poll_owner(action.actor.owner_id, "withhuman")
    executor = FakeHarnessExecutor(test_mode=True)
    executor.targets[(action.actor.owner_id, action.target_environment, action.target_id)] = (
        action.expected_target_revision
    )
    guard = OperationGuard(service, executor, prepare_provider=runtime.prepare_for_guard, clock=setup_aap[1])
    return service, runtime, requester, action, executor, guard


async def test_guard_blocks_provider_outage_after_stored_consume_then_retries_same_attempt(setup_aap):
    from perennial_authorization.adapters.harness import EffectUncertain

    service, runtime, requester, action, executor, guard = await guarded_fixture(setup_aap)
    claim = claim_for(action)
    await service.claim(requester, action.request_id, claim)
    await runtime.prepare_for_guard(requester, await service.detail(requester, action.request_id), claim)
    setup_aap[4].unavailable = True
    with pytest.raises(ProviderError):
        await guard.execute(requester, action.request_id, claim)
    assert executor.effect_count == 0
    setup_aap[4].unavailable = False
    result = await guard.execute(requester, action.request_id, claim)
    assert result.state == "succeeded" and executor.effect_count == 1
    with pytest.raises(EffectUncertain):
        await guard.execute(requester, action.request_id, claim)
    assert executor.effect_count == 1


async def test_guard_consume_response_loss_never_starts_without_confirmed_same_key(setup_aap):
    _, _, requester, action, executor, guard = await guarded_fixture(setup_aap)
    setup_aap[4].lose_consume_once = True
    with pytest.raises(ProviderError):
        await guard.execute(requester, action.request_id, claim_for(action))
    assert executor.effect_count == 0
    first_key = setup_aap[4].consume_key
    assert (await guard.execute(requester, action.request_id, claim_for(action))).state == "succeeded"
    assert executor.effect_count == 1 and first_key == setup_aap[4].consume_key


async def test_guard_never_starts_expired_already_consumed_approval(setup_aap):
    from perennial_authorization.errors import AuthorizationError

    service, runtime, requester, action, executor, guard = await guarded_fixture(setup_aap)
    claim = claim_for(action)
    await service.claim(requester, action.request_id, claim)
    await runtime.prepare_for_guard(requester, await service.detail(requester, action.request_id), claim)
    setup_aap[1].value += timedelta(minutes=3)
    with pytest.raises(AuthorizationError) as error:
        await guard.execute(requester, action.request_id, claim)
    assert error.value.code == "execution_expired"
    assert executor.effect_count == 0


async def test_instance_provision_and_update_keep_separate_credentials_and_exact_paths():
    from pydantic import SecretStr

    from perennial_authorization.providers.models import ProvisionInstanceRequest, UpdateInstanceRequest

    calls = []

    async def reply(request):
        calls.append(
            (
                request.method,
                request.url.path,
                request.headers["Authorization"],
                json.loads(request.content or b"{}"),
            )
        )
        instance = {"id": str(INSTANCE), "name": "disposable-test"}
        if request.method == "POST":
            return httpx.Response(
                201, json={"instance": instance, "credential": {"token": "issued-instance-secret"}}
            )
        return httpx.Response(200, json=instance)

    async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
        api = AAPClient("https://aap.example.test", "instance-secret", client=client)
        token = SecretStr("provisioner-secret")
        issued = await api.provision(
            ProvisionInstanceRequest(instance_name="disposable-test"),
            "instance:create:1",
            provisioner_token=token,
        )
        assert issued.credential.token.get_secret_value() == "issued-instance-secret"
        assert "issued-instance-secret" not in repr(issued)
        await api.update_instance(
            INSTANCE, UpdateInstanceRequest(delivery=None), "instance:update:1", provisioner_token=token
        )
        assert calls[0][:3] == ("POST", "/v1/instances", "Bearer provisioner-secret")
        assert calls[1][:3] == ("PATCH", f"/v1/instances/{INSTANCE}", "Bearer provisioner-secret")
        assert calls[1][3] == {"delivery": None}
        with pytest.raises(ValueError, match="separate"):
            await api.provision(
                ProvisionInstanceRequest(), "bad", provisioner_token=SecretStr("instance-secret")
            )
        assert len(calls) == 2
    with pytest.raises(ValidationError):
        UpdateInstanceRequest()


async def test_poll_backoff_survives_runtime_restart_and_honors_retry_after(setup_aap):
    from perennial_authorization.providers.registry import ProviderRuntime

    database, clock, _, _, fixture, provider = setup_aap
    service, runtime, _, _, action = await configure_core(setup_aap)
    await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    fixture.unavailable = True
    fixture.retry_after = "600"
    result = await runtime.poll_owner(action.actor.owner_id, "withhuman")
    assert result.deferred == 1 and result.errors == ("temporarily_unavailable",)
    row = await runtime.journal.get(action.actor.owner_id, action.request_id)
    assert row.poll_attempts == 1 and row.poll_error == "temporarily_unavailable"
    assert row.poll_after.replace(tzinfo=UTC) == clock() + timedelta(seconds=600)
    calls = len(fixture.calls)
    restarted = ProviderRuntime(service, database)
    restarted.register(provider)
    await restarted.poll_owner(action.actor.owner_id, "withhuman")
    assert len(fixture.calls) == calls
    clock.value += timedelta(seconds=601)
    fixture.unavailable = False
    await restarted.poll_owner(action.actor.owner_id, "withhuman")
    row = await runtime.journal.get(action.actor.owner_id, action.request_id)
    assert row.poll_error is None and row.poll_attempts == 0


async def test_permanent_poll_hold_requires_current_admin_retry(setup_aap):
    _, _, _, _, fixture, _ = setup_aap
    service, runtime, admin, requester, action = await configure_core(setup_aap)
    await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    original = json.loads(json.dumps(fixture.body["arguments"]))
    fixture.body["arguments"]["target_id"] = "changed"
    result = await runtime.poll_owner(action.actor.owner_id, "withhuman")
    assert result.errors == ("provider_conflict",)
    row = await runtime.journal.get(action.actor.owner_id, action.request_id)
    assert row.poll_error and row.poll_after is None
    fixture.body["arguments"] = original
    fixture.approve()
    calls = len(fixture.calls)
    await runtime.poll_owner(action.actor.owner_id, "withhuman")
    assert len(fixture.calls) == calls
    with pytest.raises(ProviderError) as error:
        await runtime.retry_poll(requester, action.request_id, "Retry fixed provider")
    assert error.value.status == 403
    await runtime.retry_poll(admin, action.request_id, "Verified provider restored its exact bound response")
    assert (await runtime.poll_owner(action.actor.owner_id, "withhuman")).processed == 1
    assert (await service.get(requester, action.request_id)).state == "approved"


async def test_cancel_before_delivery_never_creates_remote_review(setup_aap):
    _, _, _, _, fixture, _ = setup_aap
    service, runtime, admin, requester, action = await configure_core(setup_aap)
    await service.cancel(admin, action.request_id, expected_revision=1)
    assert await runtime.cancel_action(action.actor.owner_id, action.request_id, "withhuman") is None
    assert await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman") is None
    assert fixture.calls == []
    assert (await service.get(requester, action.request_id)).state == "cancelled"


async def test_cancel_after_lost_create_ack_reconciles_same_request_then_deletes(setup_aap):
    _, _, _, _, fixture, _ = setup_aap
    service, runtime, admin, requester, action = await configure_core(setup_aap)
    fixture.lose_create_once = True
    with pytest.raises(ProviderError):
        await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    key = fixture.create_key
    await service.cancel(admin, action.request_id, expected_revision=1)
    receipt = await runtime.cancel_action(action.actor.owner_id, action.request_id, "withhuman")
    assert receipt.state == fixture.body["status"] == "cancelled"
    assert fixture.create_key == key and fixture.consume_key is None
    assert (await service.get(requester, action.request_id)).state == "cancelled"


async def test_cancel_while_create_in_flight_is_reconciled_before_delivery_ack(setup_aap):
    _, _, _, _, fixture, _ = setup_aap
    service, runtime, admin, requester, action = await configure_core(setup_aap)

    async def cancel_during_http():
        await service.cancel(admin, action.request_id, expected_revision=1)

    fixture.on_create = cancel_during_http
    receipt = await runtime.submit_action(action.actor.owner_id, action.request_id, "withhuman")
    assert receipt.state == fixture.body["status"] == "cancelled"
    assert (await service.get(requester, action.request_id)).state == "cancelled"
    assert fixture.consume_key is None


async def test_external_secret_load_failure_preserves_local_service_and_safe_health(setup_aap):
    from perennial_authorization.providers.registry import ProviderRuntime

    database, _, _, _, fixture, _ = setup_aap
    service, _, _, requester, action = await configure_core(setup_aap)
    runtime = ProviderRuntime(service, database)

    class FailingSecrets:
        async def resolve(self, reference):
            raise RuntimeError("secret token private-value not available")

    await runtime.load_registered(FailingSecrets())
    assert fixture.calls == []
    assert (await service.get(requester, action.request_id)).state == "pending"
    health = await runtime.health(action.actor.owner_id)
    assert health[0]["enabled"] and not health[0]["available"]
    assert health[0]["configuration_error"] == "provider_configuration_invalid"
    assert "private-value" not in json.dumps(health)
    assert await runtime.health("unrelated-owner") == []
    with pytest.raises(ProviderError) as error:
        await runtime.provider(action.actor.owner_id, "withhuman")
    assert error.value.status == 503


async def test_callback_config_and_unique_route_mismatch_is_visible_hold_before_secret_lookup(setup_aap):
    from uuid import uuid4

    from perennial_authorization.persistence.models import ProviderInstance
    from perennial_authorization.providers.registry import ProviderRuntime

    database, _, _, _, fixture, _ = setup_aap
    service, _, _, _, action = await configure_core(setup_aap)
    async with database.transaction(action.actor.owner_id) as session:
        record = await session.get(ProviderInstance, (action.actor.owner_id, "withhuman"))
        record.config = {"callback_route_id": str(uuid4())}

    class UncalledSecrets:
        async def resolve(self, reference):
            raise AssertionError("Tampered routing must fail before resolving any secret")

    runtime = ProviderRuntime(service, database)
    await runtime.load_registered(UncalledSecrets())
    assert runtime.load_errors[(action.actor.owner_id, "withhuman")] == "provider_conflict"
    assert fixture.calls == []
