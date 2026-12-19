"""Fault-oriented authorization acceptance against a durable disposable database."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import pytest_asyncio
from perennial_authorization_contracts import (
    ActionEnvelope,
    ArtifactRef,
    ClaimRequest,
    DispatchStartReceipt,
    ExecutionReceipt,
    ReviewCommand,
    RunLink,
    content_digest,
)
from sqlalchemy import event, select, text

from perennial_authorization.claims import MemoryHost
from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal, ResourceGrant
from perennial_authorization.persistence import Database
from perennial_authorization.persistence.models import Action, AuditLog, OwnerState, ProviderInstance
from perennial_authorization.policies import PolicyDefinition, PolicyRule, SchemaRegistration
from perennial_authorization.service import AuthorizationService


@pytest_asyncio.fixture
async def core(tmp_path):
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'authorization.db'}", allow_sqlite=True)
    await database.migrate()
    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    host = MemoryHost(test_mode=True, revisions={("owner:1", "production", "target:1"): "rev:1"})
    service = AuthorizationService(
        database, host=host, clock=lambda: now[0], cursor_secret=b"test cursor secret " * 4
    )
    admin = Principal(owner_id="owner:1", principal_id="admin:1", role="human", scopes={"admin", "read"})
    requester = Principal(
        owner_id="owner:1",
        principal_id="requester:1",
        role="application",
        scopes={"submit", "read", "cancel"},
    )
    reviewer = Principal(
        owner_id="owner:1", principal_id="reviewer:1", role="human", scopes={"review", "read"}
    )
    executor = Principal(
        owner_id="owner:1", principal_id="executor:1", role="service", scopes={"execute", "read"}
    )
    await service.bootstrap_principal(admin)
    for principal in (requester, reviewer, executor):
        await service.register_principal(admin, principal)
        await service.set_grant(
            admin,
            ResourceGrant(
                grant_id="grant:" + principal.principal_id,
                principal_id=principal.principal_id,
                operations=principal.scopes,
                action_kinds={"*"},
                target_ids={"target:1"},
                environments={"production"},
            ),
        )
    schema = SchemaRegistration(
        action_kind="tool.dispatch",
        version="1",
        description="Dispatch a bounded test operation.",
        schema_document={
            "type": "object",
            "properties": {"value": {"type": "integer", "description": "Exact value to execute."}},
            "required": ["value"],
            "additionalProperties": False,
        },
    )
    digest = await service.register_schema(admin, schema)
    await service.register_policy(
        admin,
        PolicyDefinition(
            revision="policy:1",
            rules=(PolicyRule(rule_id="review:all", effect="review", reason="Human review required."),),
        ),
    )
    action = ActionEnvelope(
        request_id="action:1",
        action_kind="tool.dispatch",
        actor=requester.actor,
        run=RunLink(environment_id="environment:1"),
        target_id="target:1",
        target_environment="production",
        expected_target_revision="rev:1",
        payload={"value": 1},
        payload_schema_sha256=digest,
        policy_revision="policy:1",
    )
    yield SimpleNamespace(
        database=database,
        service=service,
        host=host,
        now=now,
        admin=admin,
        requester=requester,
        reviewer=reviewer,
        executor=executor,
        action=action,
        schema=schema,
    )
    await database.dispose()


async def approve(core, action=None):
    action = action or core.action
    pending = await core.service.submit(core.requester, action, action.request_id)
    return await core.service.decide(
        core.reviewer,
        action.request_id,
        ReviewCommand(
            action_sha256=pending.action_sha256,
            expected_revision=pending.revision,
            decision="approved",
            reason="Reviewed exact arguments and destination.",
        ),
    )


def claim_request(core, execution_id="execution:1"):
    return ClaimRequest(
        execution_id=execution_id, action_sha256=content_digest(core.action), expected_target_revision="rev:1"
    )


@pytest.mark.asyncio
async def test_nonexpiring_review_survives_restart_and_year(core):
    receipt = await core.service.submit(core.requester, core.action, "key:1")
    core.now[0] += timedelta(days=366)
    assert await core.service.expire_due() == 0
    restarted = AuthorizationService(
        core.database, host=core.host, clock=lambda: core.now[0], cursor_secret=b"test cursor secret " * 4
    )
    reread = await restarted.detail(core.reviewer, core.action.request_id)
    assert reread.receipt == receipt
    assert reread.action.review_deadline is None
    assert reread.action.payload == {"value": 1}
    result = await restarted.decide(
        core.reviewer,
        core.action.request_id,
        ReviewCommand(
            action_sha256=receipt.action_sha256,
            expected_revision=1,
            decision="approved",
            reason="Reviewed after one year.",
        ),
    )
    assert result.state == "approved"


@pytest.mark.asyncio
async def test_actor_owner_role_cannot_be_forged(core):
    for forged in (
        core.action.actor.model_copy(update={"owner_id": "owner:other"}),
        core.action.actor.model_copy(update={"role": "human"}),
        core.action.actor.model_copy(update={"principal_id": "admin:1"}),
    ):
        with pytest.raises(AuthorizationError) as error:
            await core.service.submit(
                core.requester, core.action.model_copy(update={"actor": forged}), "key:1"
            )
        assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_unknown_schema_extra_payload_and_digest_mismatch(core):
    for changed in (
        {"action_kind": "unknown.operation"},
        {"payload_schema_sha256": "0" * 64},
        {"payload": {"value": 1, "secret": "unregistered"}},
    ):
        with pytest.raises(AuthorizationError) as error:
            await core.service.submit(core.requester, core.action.model_copy(update=changed), "key:1")
        assert error.value.status_code == 422


@pytest.mark.asyncio
async def test_idempotency_freezes_deep_payload_and_audits_conflict(core):
    pending = await core.service.submit(core.requester, core.action, "key:1")
    assert await core.service.submit(core.requester, core.action, "key:1") == pending
    core.action.payload["value"] = 500
    with pytest.raises(AuthorizationError, match="different immutable"):
        await core.service.submit(core.requester, core.action, "key:1")
    detail = await core.service.detail(core.reviewer, "action:1")
    assert detail.action.payload == {"value": 1}
    assert content_digest(detail.action) == pending.action_sha256
    async with core.database.sessions() as session:
        rejected = (
            await session.scalars(select(AuditLog).where(AuditLog.event == "operation.rejected"))
        ).all()
        assert any(row.details["code"] == "idempotency_conflict" for row in rejected)


@pytest.mark.asyncio
async def test_concurrent_approve_deny_has_one_immutable_winner(core):
    pending = await core.service.submit(core.requester, core.action, "key:1")
    commands = [
        ReviewCommand(
            action_sha256=pending.action_sha256,
            expected_revision=1,
            decision=state,
            reason="Concurrent review.",
        )
        for state in ("approved", "denied")
    ]
    results = await asyncio.gather(
        *(core.service.decide(core.reviewer, "action:1", command) for command in commands),
        return_exceptions=True,
    )
    assert sum(not isinstance(result, Exception) for result in results) == 1
    assert (
        sum(isinstance(result, AuthorizationError) and result.status_code == 409 for result in results) == 1
    )
    page = await core.service.feed(core.requester)
    assert len(page.decisions) == 1
    assert page.decisions[0].state in {"approved", "denied"}


@pytest.mark.asyncio
async def test_repeated_decision_is_idempotent_but_changed_reason_conflicts(core):
    pending = await core.service.submit(core.requester, core.action, "key:1")
    command = ReviewCommand(
        action_sha256=pending.action_sha256, expected_revision=1, decision="approved", reason="Reviewed."
    )
    result = await core.service.decide(core.reviewer, "action:1", command)
    assert await core.service.decide(core.reviewer, "action:1", command) == result
    with pytest.raises(AuthorizationError):
        await core.service.decide(
            core.reviewer, "action:1", command.model_copy(update={"reason": "Changed history."})
        )


@pytest.mark.asyncio
async def test_cancel_after_approval_does_not_rewrite_decision_hold_blocks(core):
    approved = await approve(core)
    with pytest.raises(AuthorizationError):
        await core.service.cancel(core.requester, "action:1", expected_revision=approved.revision)
    held = await core.service.set_hold(core.admin, "action:1", active=True, reason="Deployment halted.")
    assert held.decision == approved.decision
    with pytest.raises(AuthorizationError) as error:
        await core.service.claim(core.executor, "action:1", claim_request(core))
    assert error.value.code == "action_held"


@pytest.mark.asyncio
async def test_concurrent_claim_and_start_fences_allow_one_attempt(core):
    await approve(core)
    results = await asyncio.gather(
        *(
            core.service.claim(core.executor, "action:1", claim_request(core, f"execution:{n}"))
            for n in range(8)
        ),
        return_exceptions=True,
    )
    successful = [result for result in results if not isinstance(result, Exception)]
    assert len(successful) == 1
    request = claim_request(core, successful[0].execution_id)
    assert await core.service.claim(core.executor, "action:1", request) == successful[0]
    starts = await asyncio.gather(
        *(core.service.mark_dispatch_started(core.executor, "action:1", request) for _ in range(4)),
        return_exceptions=True,
    )
    assert sum(isinstance(result, DispatchStartReceipt) for result in starts) == 1
    assert all(
        isinstance(result, DispatchStartReceipt) or result.code == "dispatch_already_started"
        for result in starts
    )


@pytest.mark.asyncio
async def test_revocation_and_target_drift_after_review_block_dispatch(core):
    await approve(core)
    request = claim_request(core)
    await core.service.claim(core.executor, "action:1", request)
    core.host.revisions[("owner:1", "production", "target:1")] = "rev:changed"
    with pytest.raises(AuthorizationError) as error:
        await core.service.mark_dispatch_started(core.executor, "action:1", request)
    assert error.value.code == "target_revision_conflict"
    core.host.revisions[("owner:1", "production", "target:1")] = "rev:1"
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:executor:1",
            principal_id="executor:1",
            operations={"execute", "read"},
            action_kinds={"*"},
            target_ids={"target:1"},
            environments={"production"},
            active=False,
        ),
    )
    with pytest.raises(AuthorizationError) as error:
        await core.service.mark_dispatch_started(core.executor, "action:1", request)
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_lost_acknowledgement_remains_uncertain_until_proven_reconciliation(core):
    await approve(core)
    request = claim_request(core)
    await core.service.claim(core.executor, "action:1", request)
    await core.service.mark_dispatch_started(core.executor, "action:1", request)
    receipt = ExecutionReceipt(
        execution_id=request.execution_id,
        request_id="action:1",
        action_sha256=request.action_sha256,
        state="uncertain",
        recorded_at=core.now[0],
    )
    uncertain = await core.service.report_execution(core.executor, "action:1", receipt)
    assert uncertain.execution_state == "uncertain"
    assert await core.service.report_execution(core.executor, "action:1", receipt) == uncertain
    with pytest.raises(AuthorizationError):
        await core.service.claim(core.executor, "action:1", request)
    succeeded = receipt.model_copy(update={"state": "succeeded"})
    with pytest.raises(AuthorizationError):
        await core.service.report_execution(core.executor, "action:1", succeeded)
    reconciled = await core.service.reconcile_execution(
        core.admin, "action:1", succeeded, proof={"artifact_id": "host:receipt", "sha256": "1" * 64}
    )
    assert reconciled.execution_state == "succeeded"
    with pytest.raises(AuthorizationError):
        await core.service.mark_dispatch_started(core.executor, "action:1", request)


@pytest.mark.asyncio
async def test_explicit_deadline_expires_but_no_deadline_does_not(core):
    finite = core.action.model_copy(update={"review_deadline": core.now[0] + timedelta(seconds=1)})
    await core.service.submit(core.requester, finite, "key:1")
    core.now[0] += timedelta(seconds=2)
    assert await core.service.expire_due() == 1
    expired = await core.service.get(core.requester, "action:1")
    assert expired.state == "expired"
    assert expired.decision.decided_by == "system:deadline"


@pytest.mark.asyncio
async def test_feed_owner_signature_and_rollback_frontier(core):
    await approve(core)
    first = await core.service.feed(core.requester)
    try:
        async with core.database.transaction(core.requester.owner_id) as session:
            owner = await session.get(OwnerState, core.requester.owner_id)
            owner.next_sequence += 1
            raise RuntimeError("transaction rolled back before publication")
    except RuntimeError:
        pass
    second_action = core.action.model_copy(update={"request_id": "action:2"})
    await approve(core, second_action)
    page = await core.service.feed(core.requester, after=first.next_cursor)
    assert [decision.request_id for decision in page.decisions] == ["action:2"]
    assert not (await core.service.feed(core.requester, after=page.next_cursor)).decisions
    with pytest.raises(AuthorizationError):
        await core.service.feed(core.requester, after=first.next_cursor + "tamper")
    foreign = Principal(owner_id="owner:2", principal_id="reader:2", role="service", scopes={"read"})
    await core.service.bootstrap_principal(foreign)
    with pytest.raises(AuthorizationError) as error:
        await core.service.feed(foreign, after=first.next_cursor)
    assert error.value.code == "invalid_cursor"


@pytest.mark.asyncio
async def test_pending_queue_is_bounded_continuable_and_oldest_first(core):
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:" + core.requester.principal_id,
            principal_id=core.requester.principal_id,
            operations=core.requester.scopes,
            action_kinds={"*"},
            target_ids={"target:1", "target:later"},
            environments={"production"},
        ),
    )
    for index in range(12):
        target = "target:later" if index >= 8 else "target:1"
        action = core.action.model_copy(
            update={"request_id": f"action:q:{index}", "target_id": target}
        )
        await core.service.submit(core.requester, action, f"key:q:{index}")
        core.now[0] += timedelta(milliseconds=1)
    # The reviewer is authorized only for the later subset; earlier rows are invisible.
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:" + core.reviewer.principal_id,
            principal_id=core.reviewer.principal_id,
            operations=frozenset({"review", "read"}),
            action_kinds={"*"},
            target_ids={"target:later"},
            environments={"production"},
        ),
    )
    statements = []

    def capture(connection, cursor, statement, parameters, context, many):
        statements.append(statement)

    event.listen(core.database.engine.sync_engine, "before_cursor_execute", capture)
    try:
        seen, cursor, pages = [], None, []
        for _ in range(12):
            page = await core.service.pending(
                core.reviewer, limit=2, after=cursor, scan_budget=4
            )
            pages.append(page)
            seen.extend(item.request_id for item in page.items)
            assert page.scanned <= 4
            if page.next_cursor is None:
                break
            cursor = page.next_cursor
        assert seen == [f"action:q:{index}" for index in range(8, 12)]
        assert pages[0].scanned == 4 and pages[0].items == []
        action_queries = [
            statement for statement in statements if "from actions" in statement.lower()
        ]
        assert action_queries
        assert all(" limit " in statement.lower() for statement in action_queries)
        with pytest.raises(AuthorizationError) as error:
            await core.service.pending(core.reviewer, after=pages[0].next_cursor + "tamper")
        assert error.value.code == "invalid_cursor"
        foreign = Principal(
            owner_id="owner:other", principal_id="reader:other", role="service", scopes={"read"}
        )
        await core.service.bootstrap_principal(foreign)
        with pytest.raises(AuthorizationError) as error:
            await core.service.pending(foreign, after=cursor)
        assert error.value.code == "invalid_cursor"
    finally:
        event.remove(core.database.engine.sync_engine, "before_cursor_execute", capture)


@pytest.mark.asyncio
async def test_reconciliation_replay_returns_retained_outcome(core):
    await approve(core)
    request = claim_request(core)
    await core.service.claim(core.executor, "action:1", request)
    await core.service.mark_dispatch_started(core.executor, "action:1", request)
    uncertain = ExecutionReceipt(
        execution_id=request.execution_id,
        request_id="action:1",
        action_sha256=request.action_sha256,
        state="uncertain",
        recorded_at=core.now[0],
    )
    await core.service.report_execution(core.executor, "action:1", uncertain)
    succeeded = uncertain.model_copy(update={"state": "succeeded"})
    proof = {"artifact_id": "host:journal:1", "sha256": "1" * 64}
    first = await core.service.reconcile_execution(
        core.admin, "action:1", succeeded, proof=proof
    )
    assert first.execution_state == "succeeded"
    # A lost reconciliation acknowledgement is safely repeatable.
    assert (
        await core.service.reconcile_execution(core.admin, "action:1", succeeded, proof=proof)
        == first
    )
    for changed in (
        {**proof, "sha256": "2" * 64},
        {**proof, "artifact_id": "host:journal:2"},
    ):
        with pytest.raises(AuthorizationError) as error:
            await core.service.reconcile_execution(
                core.admin, "action:1", succeeded, proof=changed
            )
        assert error.value.code == "execution_not_uncertain"
    with pytest.raises(AuthorizationError):
        await core.service.reconcile_execution(
            core.admin, "action:1", uncertain.model_copy(update={"state": "failed"}), proof=proof
        )
    # Recovery is separately privileged: the executor cannot reconcile.
    with pytest.raises(AuthorizationError) as error:
        await core.service.reconcile_execution(
            core.executor, "action:1", succeeded, proof=proof
        )
    assert error.value.status_code == 403
    with pytest.raises(AuthorizationError):
        await core.service.mark_dispatch_started(core.executor, "action:1", request)


@pytest.mark.asyncio
async def test_pending_queue_ties_restart_and_permission_changes(core):
    for index in range(6):
        action = core.action.model_copy(update={"request_id": f"action:t:{index}"})
        await core.service.submit(core.requester, action, f"key:t:{index}")
    # Identical timestamps exercise the request-id tiebreaker, not clock order.
    tied = core.now[0]
    async with core.database.transaction(core.requester.owner_id) as session:
        rows = (await session.scalars(select(Action))).all()
        for row in rows:
            row.created_at = tied
    seen, cursor = [], None
    for _ in range(6):
        page = await core.service.pending(core.reviewer, limit=1, after=cursor, scan_budget=1)
        seen.extend(item.request_id for item in page.items)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == [f"action:t:{index}" for index in range(6)]
    # A pending row removed mid-traversal does not strand later rows.
    first = await core.service.pending(core.reviewer, limit=2, scan_budget=2)
    assert [item.request_id for item in first.items] == ["action:t:0", "action:t:1"]
    target = await core.service.get(core.reviewer, "action:t:2")
    await core.service.decide(
        core.reviewer,
        "action:t:2",
        ReviewCommand(
            action_sha256=target.action_sha256,
            expected_revision=target.revision,
            decision="denied",
            reason="Removed during pagination.",
        ),
    )
    remaining = await core.service.pending(
        core.reviewer, limit=2, after=first.next_cursor, scan_budget=4
    )
    assert [item.request_id for item in remaining.items] == ["action:t:3", "action:t:4"]
    assert all(item.request_id != "action:t:2" for item in remaining.items)
    # A service restart preserves the owner epoch and therefore the cursor.
    restarted = AuthorizationService(
        core.database,
        host=core.host,
        clock=lambda: core.now[0],
        cursor_secret=b"test cursor secret " * 4,
    )
    resumed = await restarted.pending(core.reviewer, limit=2, after=first.next_cursor, scan_budget=4)
    assert [item.request_id for item in resumed.items] == [item.request_id for item in remaining.items]
    # Permission gained for already scanned rows appears on a fresh traversal.
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:" + core.requester.principal_id,
            principal_id=core.requester.principal_id,
            operations=core.requester.scopes,
            action_kinds={"*"},
            target_ids={"target:1", "target:later"},
            environments={"production"},
        ),
    )
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:reviewer:2",
            principal_id=core.reviewer.principal_id,
            operations=frozenset({"review", "read"}),
            action_kinds={"*"},
            target_ids={"target:1", "target:later"},
            environments={"production"},
        ),
    )
    for index in range(3):
        later = core.action.model_copy(
            update={"request_id": f"action:later:{index}", "target_id": "target:later"}
        )
        await core.service.submit(core.requester, later, f"key:later:{index}")
    fresh, cursor = [], None
    for _ in range(12):
        page = await core.service.pending(core.reviewer, limit=2, after=cursor, scan_budget=4)
        fresh.extend(item.request_id for item in page.items)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert [name for name in fresh if name.startswith("action:later:")] == [
        f"action:later:{index}" for index in range(3)
    ]


@pytest.mark.asyncio
async def test_aap_nonexpiring_selection_refused_before_delivery(core):
    async with core.database.transaction(core.admin.owner_id) as session:
        session.add(
            ProviderInstance(
                owner_id=core.admin.owner_id,
                provider_id="aap:test",
                instance_id="instance:1",
                credential_ref="secret:ref",
                base_url="https://provider.invalid",
                enabled=True,
                config={},
                capabilities={
                    "supports_nonexpiring_review": False,
                    "supports_polling": True,
                    "supports_authenticated_notifications": True,
                },
            )
        )
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:aap",
            rules=(
                PolicyRule(
                    rule_id="review:aap",
                    effect="review",
                    reason="Explicit external selection.",
                    provider_id="aap:test",
                ),
            ),
        ),
    )
    action = core.action.model_copy(update={"policy_revision": "policy:aap"})
    with pytest.raises(AuthorizationError) as error:
        await core.service.submit(core.requester, action, "key:1")
    assert error.value.code == "unsupported_capability"
    assert await core.service.lease_outbox("worker:1") == []


@pytest.mark.asyncio
async def test_credential_scope_narrowing_survives_identity_reload(core):
    await core.service.register_principal(
        core.admin, core.executor.model_copy(update={"scopes": frozenset({"read", "execute", "admin"})})
    )
    await approve(core)
    narrowed = core.executor.model_copy(update={"scopes": frozenset({"read"})})
    with pytest.raises(AuthorizationError) as error:
        await core.service.claim(narrowed, "action:1", claim_request(core))
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_evidence_pin_integrity_before_approval_and_dispatch(core):
    data = b"immutable evaluated release"
    evidence = ArtifactRef(
        artifact_id="artifact:report",
        sha256=hashlib.sha256(data).hexdigest(),
        media_type="text/plain",
        byte_size=len(data),
    )
    action = core.action.model_copy(update={"evidence": (evidence,)})
    pending = await core.service.submit(core.requester, action, "key:1")
    command = ReviewCommand(
        action_sha256=pending.action_sha256,
        expected_revision=1,
        decision="approved",
        reason="Reviewed pinned report.",
    )
    with pytest.raises(AuthorizationError) as error:
        await core.service.decide(core.reviewer, "action:1", command)
    assert error.value.code == "evidence_gap"
    core.host.artifacts[("owner:1", evidence.artifact_id)] = data
    await core.service.decide(core.reviewer, "action:1", command)
    with pytest.raises(AuthorizationError, match="cannot be removed"):
        core.host.remove_artifact("owner:1", evidence.artifact_id)
    core.host.artifacts[("owner:1", evidence.artifact_id)] = b"tampered"
    with pytest.raises(AuthorizationError) as error:
        await core.service.claim(
            core.executor,
            "action:1",
            ClaimRequest(
                execution_id="exec:1", action_sha256=content_digest(action), expected_target_revision="rev:1"
            ),
        )
    assert error.value.code == "evidence_gap"


@pytest.mark.asyncio
async def test_policy_deny_precedence_and_requester_separation(core):
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:deny",
            rules=(
                PolicyRule(rule_id="allow:first", effect="allow", reason="Broad allow."),
                PolicyRule(
                    rule_id="deny:last",
                    effect="deny",
                    reason="Explicit destination deny.",
                    environments=("production",),
                ),
            ),
        ),
    )
    action = core.action.model_copy(update={"policy_revision": "policy:deny"})
    result = await core.service.submit(core.requester, action, "key:1")
    assert result.state == "denied"
    assert result.decision.reason == "Explicit destination deny."


@pytest.mark.asyncio
async def test_unknown_or_incomplete_schema_rejected_without_mutation(core):
    async with core.database.engine.begin() as connection:
        await connection.execute(text("UPDATE alembic_version SET version_num='9999'"))
    with pytest.raises(AuthorizationError) as error:
        await core.database.migrate()
    assert error.value.code == "schema_unknown"
    async with core.database.engine.connect() as connection:
        assert await connection.scalar(text("SELECT version_num FROM alembic_version")) == "9999"


@pytest.mark.asyncio
async def test_sdk_link_resolution_lease_survives_early_decision_and_worker_crash(core):
    action = core.action.model_copy(
        update={
            "run": RunLink(
                environment_id="environment:1",
                conversation_id="conversation:1",
                run_id="run:1",
                execution_key="sdk:execution:1",
                sdk_authorization_request_id="sdk:authorization:1",
            )
        }
    )
    link = {
        "environment_id": "environment:1",
        "conversation_id": "conversation:1",
        "run_id": "run:1",
        "execution_key": "sdk:execution:1",
        "sdk_authorization_request_id": "sdk:authorization:1",
        "partition": "partition:1",
        "profile_revision": "profile:1",
        "tool_binding": "1" * 64,
    }
    pending = await core.service.submit(core.requester, action, "sdk:key:1", sdk_link=link)
    await core.service.decide(
        core.reviewer,
        action.request_id,
        ReviewCommand(
            action_sha256=pending.action_sha256,
            expected_revision=1,
            decision="approved",
            reason="Early review before SDK deferral commits.",
        ),
    )
    intents = await core.service.lease_resolution_intents("worker:1", lease_seconds=2)
    assert len(intents) == 1
    intent = intents[0]
    assert intent["link"]["profile_revision"] == "profile:1"
    assert intent["decision"]["state"] == "approved"
    assert await core.service.lease_resolution_intents("worker:2") == []
    # UnknownAuthorization is retried durably, preserving the decision.
    await core.service.finish_resolution_intent(
        intent["id"],
        intent["lease_fence"],
        state="pending",
        reason="SDK pending row not committed yet.",
        retry_after_seconds=1,
    )
    core.now[0] += timedelta(seconds=2)
    replay = (await core.service.lease_resolution_intents("worker:2", lease_seconds=1))[0]
    assert replay["id"] == intent["id"]
    assert replay["lease_fence"] > intent["lease_fence"]
    # Worker died after remote resolve. Lease expiry permits the same logical resolution.
    core.now[0] += timedelta(seconds=2)
    recovered = (await core.service.lease_resolution_intents("worker:3"))[0]
    with pytest.raises(AuthorizationError) as error:
        await core.service.finish_resolution_intent(replay["id"], replay["lease_fence"], state="applied")
    assert error.value.code == "lease_lost"
    await core.service.finish_resolution_intent(
        recovered["id"], recovered["lease_fence"], state="applied", receipt={"status": "duplicate"}
    )
    assert await core.service.lease_resolution_intents("worker:4") == []
    retained = await core.service.get_sdk_link("owner:1", "environment:1", "sdk:execution:1")
    assert retained["state"] == "resolved"


@pytest.mark.asyncio
async def test_sdk_profile_cannot_rebind_and_accepted_job_is_operational_metadata(core):
    action = core.action.model_copy(
        update={
            "run": RunLink(
                environment_id="environment:1",
                execution_key="sdk:exec",
                sdk_authorization_request_id="sdk:auth",
            )
        }
    )
    link = {
        "environment_id": "environment:1",
        "execution_key": "sdk:exec",
        "sdk_authorization_request_id": "sdk:auth",
        "partition": "partition:1",
        "profile_revision": "profile:1",
        "tool_binding": "1" * 64,
    }
    first = await core.service.submit(core.requester, action, "key:1", sdk_link=link)
    with pytest.raises(AuthorizationError) as error:
        await core.service.submit(
            core.requester, action, "key:1", sdk_link={**link, "profile_revision": "profile:changed"}
        )
    assert error.value.code == "sdk_binding_conflict"
    await core.service.record_sdk_acceptance(
        "owner:1", "environment:1", "sdk:exec", external_job_id="job:1", executor_ref="host:1"
    )
    assert await core.service.submit(core.requester, action, "key:1", sdk_link=link) == first
    with pytest.raises(AuthorizationError) as error:
        await core.service.record_sdk_acceptance(
            "owner:1", "environment:1", "sdk:exec", external_job_id="job:2", executor_ref="host:1"
        )
    assert error.value.code == "sdk_acceptance_conflict"


@pytest.mark.asyncio
async def test_delivery_lease_fences_and_no_provider_fallback(core):
    evidence = ArtifactRef(
        artifact_id="artifact:1", sha256="0" * 64, media_type="application/json", byte_size=0
    )
    action = core.action.model_copy(update={"evidence": (evidence,)})
    await core.service.submit(core.requester, action, "key:1")
    leased = (await core.service.lease_outbox("worker:1", kind="evidence.pin", lease_seconds=1))[0]
    assert await core.service.lease_outbox("worker:2", kind="evidence.pin") == []
    core.now[0] += timedelta(seconds=2)
    replay = (await core.service.lease_outbox("worker:2", kind="evidence.pin"))[0]
    assert replay["id"] == leased["id"]
    with pytest.raises(AuthorizationError):
        await core.service.finish_outbox(leased["id"], leased["lease_fence"])
    await core.service.finish_outbox(
        replay["id"], replay["lease_fence"], state="blocked", error_code="evidence_gap"
    )
    assert (await core.service.get(core.requester, "action:1")).state == "pending"


@pytest.mark.asyncio
async def test_external_consumption_expiry_and_disabled_provider(core):
    from perennial_authorization_contracts import ApprovalDecision

    from perennial_authorization.persistence.models import ProviderRequest

    async with core.database.transaction(core.admin.owner_id) as session:
        session.add(
            ProviderInstance(
                owner_id=core.admin.owner_id,
                provider_id="aap:test",
                instance_id="instance:1",
                credential_ref="secret:ref",
                base_url="https://provider.invalid",
                enabled=True,
                config={},
                capabilities={
                    "supports_nonexpiring_review": False,
                    "supports_polling": True,
                    "supports_authenticated_notifications": True,
                },
            )
        )
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:aap",
            rules=(
                PolicyRule(
                    rule_id="review:aap", effect="review", reason="External review.", provider_id="aap:test"
                ),
            ),
        ),
    )
    action = core.action.model_copy(
        update={"policy_revision": "policy:aap", "review_deadline": core.now[0] + timedelta(hours=1)}
    )
    pending = await core.service.submit(core.requester, action, "key:1")
    async with core.database.transaction(core.admin.owner_id) as session:
        session.add(
            ProviderRequest(
                owner_id="owner:1",
                request_id="action:1",
                provider_id="aap:test",
                action_sha256=pending.action_sha256,
                instance_id="instance:1",
                idempotency_key="key:1",
                request_sha256="1" * 64,
                request_body={},
                upstream_request_id="upstream:1",
                state="approved",
                updated_at=core.now[0],
            )
        )
    decision = ApprovalDecision(
        decision_id="decision:external",
        request_id="action:1",
        action_sha256=pending.action_sha256,
        state="approved",
        decided_by="aap:reviewer",
        decided_at=core.now[0],
        reason="Approved externally.",
        provider_reference="upstream:1",
        execution_not_after=core.now[0] + timedelta(seconds=20),
    )
    await core.service.apply_provider_decision("owner:1", "action:1", decision, provider_id="aap:test")
    request = ClaimRequest(
        execution_id="execution:1", action_sha256=pending.action_sha256, expected_target_revision="rev:1"
    )
    prepared = await core.service.claim(core.executor, "action:1", request)
    assert prepared.state == "prepared"
    with pytest.raises(AuthorizationError) as error:
        await core.service.mark_dispatch_started(core.executor, "action:1", request)
    assert error.value.code == "claim_not_ready"
    await core.service.confirm_provider_consumption("owner:1", "action:1", "execution:1", "consumption:1")
    async with core.database.transaction("owner:1") as session:
        instance = await session.get(ProviderInstance, ("owner:1", "aap:test"))
        instance.enabled = False
    with pytest.raises(AuthorizationError) as error:
        await core.service.check_dispatch(core.executor, "action:1", request)
    assert error.value.code == "provider_unavailable"
    async with core.database.transaction("owner:1") as session:
        instance = await session.get(ProviderInstance, ("owner:1", "aap:test"))
        instance.enabled = True
    core.now[0] += timedelta(seconds=21)
    with pytest.raises(AuthorizationError) as error:
        await core.service.mark_dispatch_started(core.executor, "action:1", request)
    assert error.value.code == "execution_expired"
    assert (await core.service.get(core.requester, "action:1")).decision == decision


@pytest.mark.asyncio
async def test_project_grants_and_trusted_resource_binding_cannot_drift(core):
    from perennial_authorization.identity import ResourceBinding

    binding = ResourceBinding(
        target_id="target:1",
        target_environment="production",
        project_id="project:1",
        resource_class="deployment",
        revision="binding:1",
    )
    await core.service.register_resource(core.admin, binding)
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:requester:1",
            principal_id="requester:1",
            operations={"submit", "read", "cancel"},
            action_kinds={"*"},
            target_ids={"target:1"},
            environments={"production"},
            project_ids={"project:1"},
        ),
    )
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:projects",
            rules=(
                PolicyRule(
                    rule_id="project:review",
                    effect="review",
                    reason="Review this registered project.",
                    projects=("project:1",),
                ),
            ),
        ),
    )
    action = core.action.model_copy(update={"policy_revision": "policy:projects"})
    pending = await core.service.submit(core.requester, action, "key:1")
    detail = await core.service.detail(core.reviewer, "action:1")
    assert detail.resource_binding["project_id"] == "project:1"
    await core.service.decide(
        core.reviewer,
        "action:1",
        ReviewCommand(
            action_sha256=pending.action_sha256,
            expected_revision=1,
            decision="approved",
            reason="Reviewed the trusted project.",
        ),
    )
    await core.service.register_resource(
        core.admin, binding.model_copy(update={"project_id": "project:2", "revision": "binding:2"})
    )
    with pytest.raises(AuthorizationError) as error:
        await core.service.claim(
            core.executor,
            "action:1",
            ClaimRequest(
                execution_id="exec:1", action_sha256=pending.action_sha256, expected_target_revision="rev:1"
            ),
        )
    assert error.value.code == "resource_binding_changed"


@pytest.mark.asyncio
async def test_production_promotion_cannot_autoactivate_or_self_approve(core):
    data = b"approved evidence"
    ref = ArtifactRef(
        artifact_id="artifact:report",
        sha256=hashlib.sha256(data).hexdigest(),
        media_type="text/plain",
        byte_size=len(data),
    )
    core.host.artifacts[("owner:1", ref.artifact_id)] = data
    digest = await core.service.register_schema(
        core.admin, core.schema.model_copy(update={"action_kind": "candidate.promote"})
    )
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:auto",
            rules=(PolicyRule(rule_id="auto", effect="allow", reason="A test evaluator passed."),),
        ),
    )
    requester = core.requester.model_copy(
        update={"scopes": frozenset({"submit", "review", "read", "cancel"})}
    )
    await core.service.register_principal(core.admin, requester)
    await core.service.set_grant(
        core.admin,
        ResourceGrant(
            grant_id="grant:requester:1",
            principal_id="requester:1",
            operations={"submit", "read", "cancel", "review"},
            action_kinds={"*"},
            target_ids={"target:1"},
            environments={"production"},
        ),
    )
    action = core.action.model_copy(
        update={
            "action_kind": "candidate.promote",
            "candidate_sha256": "1" * 64,
            "evidence": (ref,),
            "payload_schema_sha256": digest,
            "policy_revision": "policy:auto",
        }
    )
    pending = await core.service.submit(requester, action, "key:1")
    assert pending.state == "pending"
    with pytest.raises(AuthorizationError, match="separate identities"):
        await core.service.decide(
            requester,
            "action:1",
            ReviewCommand(
                action_sha256=pending.action_sha256,
                expected_revision=1,
                decision="approved",
                reason="I approved my own change.",
            ),
        )


@pytest.mark.asyncio
async def test_policy_exception_fails_closed(core, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("sensitive policy failure")

    monkeypatch.setattr("perennial_authorization.service.evaluate", broken)
    with pytest.raises(AuthorizationError) as error:
        await core.service.submit(core.requester, core.action, "key:1")
    assert error.value.code == "policy_unavailable"
    assert "sensitive" not in error.value.message


@pytest.mark.asyncio
async def test_ordered_migration_preserves_revision1_records(tmp_path):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    from perennial_authorization.persistence import database as database_module

    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'upgrade.db'}", allow_sqlite=True)
    config = Config()
    config.set_main_option("script_location", str(Path(database_module.__file__).parent / "migrations"))
    config.set_main_option("sqlalchemy.url", database.url)
    await asyncio.to_thread(command.upgrade, config, "0001")
    # Write through a raw test session to simulate records created by revision 1;
    # the current service intentionally refuses writes until revision 2 is ready.
    async with database.sessions.begin() as session:
        session.add(
            Action(
                owner_id="owner:existing",
                request_id="action:existing",
                idempotency_key="key:existing",
                canonical=b"retained bytes",
                sha256="1" * 64,
                state="pending",
                revision=1,
                provider_id="local",
                policy_reason="Retained decision review.",
                execution_state="not_started",
                created_at=datetime.now(UTC),
            )
        )
    with pytest.raises(AuthorizationError):
        await database.check_ready()
    await database.migrate()
    async with database.sessions() as session:
        row = await session.get(Action, ("owner:existing", "action:existing"))
        assert row.canonical == b"retained bytes"
        assert row.review_deadline is None
    await database.migrate()
    await database.dispose()


def test_strict_schema_registration_rejects_remote_refs_and_undescribed_fields():
    from perennial_authorization.policies.engine import validate_schema

    for property_schema in (
        {"type": "string"},
        {"description": "Remote value", "$ref": "https://attacker.invalid/schema"},
        {"description": "Unknown local value", "$ref": "#/$defs/missing"},
    ):
        with pytest.raises(AuthorizationError) as error:
            validate_schema(
                {"type": "object", "properties": {"value": property_schema}, "additionalProperties": False}
            )
        assert error.value.code == "invalid_schema"


def test_postgresql_ddl_compiles_for_all_owned_tables():
    from sqlalchemy.dialects.postgresql import dialect
    from sqlalchemy.schema import CreateIndex, CreateTable

    from perennial_authorization.persistence.models import Base

    for table in Base.metadata.sorted_tables:
        sql = str(CreateTable(table).compile(dialect=dialect()))
        assert "CREATE TABLE" in sql
        for index in table.indexes:
            assert "CREATE" in str(CreateIndex(index).compile(dialect=dialect()))


@pytest.mark.asyncio
async def test_reviewer_group_revocation_is_current_and_transport_intersected(core):
    await core.service.set_reviewer_group(core.admin, "reviewers:release", [core.reviewer.principal_id])
    reviewer = await core.service.principal(core.reviewer.owner_id, core.reviewer.principal_id)
    assert "reviewers:release" in reviewer.groups
    await core.service.register_policy(
        core.admin,
        PolicyDefinition(
            revision="policy:groups",
            rules=(
                PolicyRule(
                    rule_id="group:review",
                    effect="review",
                    reason="Named reviewer group.",
                    reviewer_group="reviewers:release",
                ),
            ),
        ),
    )
    action = core.action.model_copy(update={"policy_revision": "policy:groups"})
    pending = await core.service.submit(core.requester, action, "key:1")
    command = ReviewCommand(
        action_sha256=pending.action_sha256, expected_revision=1, decision="approved", reason="Group review."
    )
    with pytest.raises(AuthorizationError):
        await core.service.decide(reviewer.model_copy(update={"groups": frozenset()}), "action:1", command)
    await core.service.set_reviewer_group(core.admin, "reviewers:release", [])
    with pytest.raises(AuthorizationError):
        await core.service.decide(reviewer, "action:1", command)


@pytest.mark.asyncio
async def test_blocked_delivery_requeue_is_scoped_fenced_and_never_resets_effect(core):
    evidence = ArtifactRef(
        artifact_id="artifact:1", sha256="0" * 64, media_type="application/json", byte_size=0
    )
    action = core.action.model_copy(update={"evidence": (evidence,)})
    await core.service.submit(core.requester, action, "key:1")
    leased = (await core.service.lease_outbox("worker:1"))[0]
    await core.service.finish_outbox(
        leased["id"], leased["lease_fence"], state="blocked", error_code="evidence_gap"
    )
    blocked = (await core.service.list_blocked_deliveries(core.admin))[0]
    with pytest.raises(AuthorizationError):
        await core.service.requeue_delivery(
            core.requester, blocked["id"], expected_fence=blocked["lease_fence"]
        )
    await core.service.requeue_delivery(core.admin, blocked["id"], expected_fence=blocked["lease_fence"])
    with pytest.raises(AuthorizationError):
        await core.service.requeue_delivery(core.admin, blocked["id"], expected_fence=blocked["lease_fence"])
    again = (await core.service.lease_outbox("worker:2"))[0]
    assert again["id"] == blocked["id"]
    assert again["lease_fence"] > blocked["lease_fence"]
    assert (await core.service.get(core.requester, "action:1")).execution_state == "not_started"


@pytest.mark.asyncio
async def test_stats_are_owner_scoped_and_have_no_identity_labels(core):
    await core.service.submit(core.requester, core.action, "key:1")
    stats = await core.service.stats(owner_id="owner:1")
    assert stats["pending_reviews"] == 1
    assert stats["expired_execution_approvals"] == 0
    assert (await core.service.stats(owner_id="owner:unrelated"))["pending_reviews"] == 0
    assert all(isinstance(value, (int, float)) for value in stats.values())


@pytest.mark.asyncio
async def test_invalid_identifier_and_non_utc_timestamp_are_typed_errors(core):
    with pytest.raises(AuthorizationError) as error:
        await core.service.submit(core.requester, core.action, "invalid key with spaces")
    assert error.value.status_code == 422
    action = core.action.model_copy(
        update={"review_deadline": datetime.fromisoformat("2027-01-01T00:00:00+03:00")}
    )
    with pytest.raises(AuthorizationError) as error:
        await core.service.submit(core.requester, action, "key:1")
    assert error.value.code == "invalid_timestamp"


@pytest.mark.asyncio
async def test_delivery_honors_provider_retry_after_beyond_normal_backoff(core):
    evidence = ArtifactRef(
        artifact_id="artifact:1", sha256="0" * 64, media_type="application/json", byte_size=0
    )
    await core.service.submit(
        core.requester, core.action.model_copy(update={"evidence": (evidence,)}), "key:1"
    )
    item = (await core.service.lease_outbox("worker:1"))[0]
    await core.service.finish_outbox(
        item["id"],
        item["lease_fence"],
        state="pending",
        retry_after_seconds=3600,
        error_code="provider_rate_limited",
    )
    core.now[0] += timedelta(seconds=301)
    assert await core.service.lease_outbox("worker:2") == []
    core.now[0] += timedelta(seconds=3300)
    assert (await core.service.lease_outbox("worker:2"))[0]["id"] == item["id"]


@pytest.mark.asyncio
async def test_explicit_retention_release_survives_restart_and_fences_stale_pin(core):
    data = b"retained report"
    ref = ArtifactRef(
        artifact_id="artifact:release",
        sha256=hashlib.sha256(data).hexdigest(),
        media_type="text/plain",
        byte_size=len(data),
    )
    action = core.action.model_copy(update={"evidence": (ref,)})
    core.host.artifacts[("owner:1", ref.artifact_id)] = data
    await core.service.submit(core.requester, action, "key:1")
    with pytest.raises(AuthorizationError) as error:
        await core.service.request_evidence_release(
            core.admin, "action:1", reason="Cannot discard pending review evidence."
        )
    assert error.value.code == "retention_required"
    pin = (await core.service.lease_outbox("worker:pin", kind="evidence.pin", lease_seconds=10))[0]
    await core.service.reconcile_evidence("owner:1", "action:1")
    await core.service.cancel(core.requester, "action:1", expected_revision=1, reason="No longer requested.")
    with pytest.raises(AuthorizationError) as error:
        await core.service.request_evidence_release(
            core.admin, "action:1", reason="Explicit retention cleanup."
        )
    assert error.value.code == "evidence_pin_busy"
    core.now[0] += timedelta(seconds=11)
    released = await core.service.request_evidence_release(
        core.admin, "action:1", reason="Explicit retention cleanup."
    )
    assert released["state"] == "release_pending"
    restarted = AuthorizationService(
        core.database, host=core.host, clock=lambda: core.now[0], cursor_secret=b"test cursor secret " * 4
    )
    await restarted.reconcile_evidence_release("owner:1", "action:1")
    await restarted.reconcile_evidence_release("owner:1", "action:1")
    assert not core.host.pins
    with pytest.raises(AuthorizationError) as error:
        await core.service.finish_outbox(pin["id"], pin["lease_fence"])
    assert error.value.code == "lease_lost"
    with pytest.raises(AuthorizationError) as error:
        await restarted.reconcile_evidence("owner:1", "action:1")
    assert error.value.code == "evidence_released"
    with pytest.raises(AuthorizationError):
        await core.host.pin_evidence(action)
    assert (await restarted.request_evidence_release(core.admin, "action:1", reason="Idempotent cleanup."))[
        "state"
    ] == "released"
    assert (await restarted.stats(owner_id="owner:1"))["evidence_pin_debt"] == 0


@pytest.mark.asyncio
async def test_approved_unstarted_and_uncertain_actions_cannot_release_evidence(core):
    data = b"release requires known terminal effect"
    ref = ArtifactRef(
        artifact_id="artifact:release",
        sha256=hashlib.sha256(data).hexdigest(),
        media_type="text/plain",
        byte_size=len(data),
    )
    core.host.artifacts[("owner:1", ref.artifact_id)] = data
    core.action = core.action.model_copy(update={"evidence": (ref,)})
    await approve(core)
    with pytest.raises(AuthorizationError) as error:
        await core.service.request_evidence_release(
            core.admin, "action:1", reason="Unsafe unstarted cleanup."
        )
    assert error.value.code == "retention_required"
    request = claim_request(core)
    await core.service.claim(core.executor, "action:1", request)
    await core.service.mark_dispatch_started(core.executor, "action:1", request)
    await core.service.report_execution(
        core.executor,
        "action:1",
        ExecutionReceipt(
            execution_id=request.execution_id,
            request_id="action:1",
            action_sha256=request.action_sha256,
            state="uncertain",
            recorded_at=core.now[0],
        ),
    )
    with pytest.raises(AuthorizationError) as error:
        await core.service.request_evidence_release(
            core.admin, "action:1", reason="Unsafe unknown-outcome cleanup."
        )
    assert error.value.code == "retention_required"


@pytest.mark.asyncio
async def test_first_write_checks_schema_readiness_even_without_api_startup(tmp_path):
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'unmigrated.db'}", allow_sqlite=True)
    with pytest.raises(AuthorizationError) as error:
        async with database.transaction("owner:test"):
            pytest.fail("A write transaction entered an unmigrated schema")
    assert error.value.code == "schema_not_ready"
    await database.migrate()
    await database.dispose()
    restarted = Database(database.url, allow_sqlite=True)
    async with restarted.transaction("owner:test"):
        pass
    assert restarted._ready
    await restarted.dispose()
