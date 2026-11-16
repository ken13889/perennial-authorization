"""A3: shared-service identity binding without cross-run aliasing or evidence drift."""

from __future__ import annotations

import pytest
import pytest_asyncio
from continuum_authorization_contracts import ActionEnvelope, RunLink
from host_fixtures import artifact, build_shared_lane
from sqlalchemy import func, select

from continuum_authorization.errors import AuthorizationError
from continuum_authorization.persistence.models import Action


@pytest_asyncio.fixture
async def shared_lane(tmp_path):
    lane = await build_shared_lane(tmp_path / "shared")
    yield lane
    await lane.database.dispose()


def action(lane, label, request_id, payload, *, evidence=()):
    owner = lane.owners[label]
    return ActionEnvelope(
        request_id=request_id,
        action_kind="run.action",
        actor=owner["requester"].actor,
        run=RunLink(environment_id=f"run:{label}"),
        target_id=owner["target"],
        target_environment="local-testing",
        expected_target_revision=owner["revision"],
        payload=payload,
        payload_schema_sha256=owner["schema_digest"],
        evidence=evidence,
        policy_revision=owner["policy_revision"],
    )


async def submit(lane, label, envelope, key):
    return await lane.service.submit(lane.owners[label]["requester"], envelope, key)


async def test_run_qualified_keys_create_distinct_actions_and_replay_exactly(shared_lane):
    lane = shared_lane
    first = await submit(
        lane, "alpha", action(lane, "alpha", "run:alpha:review:1", {"value": 1}), "run:alpha:review:1"
    )
    second = await submit(
        lane, "alpha", action(lane, "alpha", "run:alpha:review:2", {"value": 2}), "run:alpha:review:2"
    )
    assert first.request_id == "run:alpha:review:1"
    assert second.request_id == "run:alpha:review:2"
    assert first.action_sha256 != second.action_sha256

    replay = await submit(
        lane, "alpha", action(lane, "alpha", "run:alpha:review:1", {"value": 1}), "run:alpha:review:1"
    )
    assert replay == first

    async with lane.database.sessions() as session:
        count = await session.scalar(
            select(func.count()).select_from(Action).where(Action.owner_id == "owner:alpha")
        )
    assert count == 2


async def test_same_key_with_changed_bytes_or_evidence_conflicts(shared_lane):
    lane = shared_lane
    original_body = b'{"evidence":"original"}'
    changed_body = b'{"evidence":"changed"}'
    original = artifact(original_body, "artifact:original")
    changed = artifact(changed_body, "artifact:changed")

    pending = await submit(
        lane,
        "alpha",
        action(
            lane,
            "alpha",
            "run:alpha:evidence:1",
            {"value": 1},
            evidence=(original,),
        ),
        "run:alpha:evidence:1",
    )

    with pytest.raises(AuthorizationError) as changed_evidence:
        await submit(
            lane,
            "alpha",
            action(
                lane,
                "alpha",
                "run:alpha:evidence:1",
                {"value": 1},
                evidence=(changed,),
            ),
            "run:alpha:evidence:1",
        )
    assert changed_evidence.value.code == "idempotency_conflict"

    with pytest.raises(AuthorizationError) as changed_payload:
        await submit(
            lane,
            "alpha",
            action(lane, "alpha", "run:alpha:evidence:1", {"value": 2}, evidence=(original,)),
            "run:alpha:evidence:1",
        )
    assert changed_payload.value.code == "idempotency_conflict"

    detail = await lane.service.detail(lane.owners["alpha"]["requester"], "run:alpha:evidence:1")
    assert detail.action.evidence == (original,)
    assert detail.receipt.action_sha256 == pending.action_sha256


async def test_two_owners_can_reuse_identifiers_without_aliasing(shared_lane):
    lane = shared_lane
    alpha = await submit(
        lane, "alpha", action(lane, "alpha", "run:shared:review:1", {"value": 1}), "run:shared:review:1"
    )
    beta = await submit(
        lane, "beta", action(lane, "beta", "run:shared:review:1", {"value": 2}), "run:shared:review:1"
    )
    assert alpha.request_id == beta.request_id
    assert alpha.action_sha256 != beta.action_sha256

    alpha_detail = await lane.service.detail(lane.owners["alpha"]["requester"], "run:shared:review:1")
    beta_detail = await lane.service.detail(lane.owners["beta"]["requester"], "run:shared:review:1")
    assert alpha_detail.action.actor.owner_id == "owner:alpha"
    assert beta_detail.action.actor.owner_id == "owner:beta"

    await submit(
        lane, "alpha", action(lane, "alpha", "run:alpha:only:1", {"value": 3}), "run:alpha:only:1"
    )
    with pytest.raises(AuthorizationError) as hidden:
        await lane.service.get(lane.owners["beta"]["requester"], "run:alpha:only:1")
    assert hidden.value.status_code == 404
