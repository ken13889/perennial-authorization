"""A1: durable evidence-reader conformance for the authenticated review surface.

The route under test is the public ``GET /v1/actions/{id}/evidence/{artifact_id}``
surface. The host is a file-backed reader rather than ``MemoryHost`` so these tests
prove the documented callback contract instead of an in-process artifact map.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest
import pytest_asyncio
from host_fixtures import artifact, build_evidence_lane

from perennial_authorization.api.app import create_app
from perennial_authorization.config import Settings
from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal


@pytest_asyncio.fixture
async def evidence_stack(tmp_path):
    lane = await build_evidence_lane(tmp_path / "evidence")
    settings = Settings(
        environment="test",
        database_url=lane.database.url,
        cursor_secret="e" * 32,
        public_base_url="http://test",
    )
    app = create_app(lane.service, lane.backend, settings=settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield SimpleNamespace(
            lane=lane,
            client=client,
            app=app,
            headers=lambda name: {"Authorization": f"Bearer {lane.tokens[name]}"},
        )
    await lane.database.dispose()


def evidence_url(request_id: str, artifact_id: str) -> str:
    return (
        f"/v1/actions/{quote(request_id, safe='')}/evidence/{quote(artifact_id, safe='')}"
    )


async def submit(lane, action, key):
    return await lane.service.submit(lane.requester, action, key)


async def test_durable_reader_returns_exact_pinned_bytes(evidence_stack):
    s = evidence_stack
    lane = s.lane
    await submit(lane, lane.action(), "evidence:key:1")

    detail = await s.client.get("/v1/actions/evidence:1/detail", headers=s.headers("reviewer"))
    assert detail.status_code == 200
    assert detail.json()["action"]["evidence"] == [lane.artifact.model_dump(mode="json")]

    response = await s.client.get(
        evidence_url("evidence:1", "artifact:report"), headers=s.headers("reviewer")
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["artifact"] == lane.artifact.model_dump(mode="json")
    assert payload["content_utf8"].encode() == lane.body
    assert lane.host.reads == 1


async def test_reader_requires_owner_membership_and_current_permission(evidence_stack):
    s = evidence_stack
    lane = s.lane
    await submit(lane, lane.action(), "evidence:key:1")
    action = lane.action()

    # An artifact that is not bound to this exact action is never fetched.
    missing = await s.client.get(
        evidence_url("evidence:1", "artifact:other"), headers=s.headers("reviewer")
    )
    assert missing.status_code == 404 and missing.json()["code"] == "not_found"

    # The trusted host itself rejects an unregistered principal and a foreign owner.
    unregistered = Principal(
        owner_id=lane.reviewer.owner_id,
        principal_id="unregistered:evidence",
        role="human",
        scopes={"read", "review"},
    )
    with pytest.raises(AuthorizationError) as error:
        await lane.host.read_evidence(
            unregistered, action, lane.artifact, max_bytes=1_048_576
        )
    assert error.value.status_code == 403
    foreign = Principal(
        owner_id="owner:other",
        principal_id=lane.reviewer.principal_id,
        role="human",
        scopes={"read", "review"},
    )
    with pytest.raises(AuthorizationError) as error:
        await lane.host.read_evidence(foreign, action, lane.artifact, max_bytes=1_048_576)
    assert error.value.status_code == 403

    # Current permission is reloaded per request; disabling the principal fails closed.
    await lane.service.register_principal(
        lane.admin, lane.reviewer.model_copy(update={"disabled": True})
    )
    denied = await s.client.get(
        evidence_url("evidence:1", "artifact:report"), headers=s.headers("reviewer")
    )
    assert denied.status_code == 401 and denied.json()["code"] == "unauthenticated"
    assert lane.body.decode() not in denied.text
    with pytest.raises(AuthorizationError):
        await lane.host.read_evidence(
            lane.reviewer.model_copy(update={"disabled": True}),
            action,
            lane.artifact,
            max_bytes=1_048_576,
        )


async def test_tampered_missing_and_resized_bytes_fail_closed(evidence_stack):
    s = evidence_stack
    lane = s.lane
    await submit(lane, lane.action(), "evidence:key:1")
    url = evidence_url("evidence:1", "artifact:report")
    path = lane.host._path(lane.requester.owner_id, "artifact:report")

    assert path.read_bytes() == lane.body
    path.write_bytes(b"X" + lane.body[1:])  # same length, different digest
    tampered = await s.client.get(url, headers=s.headers("reviewer"))
    assert tampered.status_code == 409 and tampered.json()["code"] == "evidence_gap"
    assert lane.body.decode() not in tampered.text

    path.unlink()
    unavailable = await s.client.get(url, headers=s.headers("reviewer"))
    assert unavailable.status_code == 409 and unavailable.json()["code"] == "evidence_unavailable"

    path.write_bytes(lane.body[:-1])
    resized = await s.client.get(url, headers=s.headers("reviewer"))
    assert resized.status_code == 409 and resized.json()["code"] == "evidence_gap"


async def test_binary_and_oversize_evidence_are_explicit_errors(evidence_stack):
    s = evidence_stack
    lane = s.lane

    binary_body = b"\xff\xfe\x00\x01not-utf8"
    lane.host.store(lane.requester.owner_id, "artifact:binary", binary_body)
    binary_action = lane.action(
        "evidence:binary:1", artifact=artifact(binary_body, "artifact:binary")
    )
    await submit(lane, binary_action, "evidence:key:binary")
    binary = await s.client.get(
        evidence_url("evidence:binary:1", "artifact:binary"), headers=s.headers("reviewer")
    )
    assert binary.status_code == 422 and binary.json()["code"] == "evidence_not_text"

    reads_before = lane.host.reads
    oversize_body = b"a" * 1_048_577
    lane.host.store(lane.requester.owner_id, "artifact:oversize", oversize_body)
    oversize_action = lane.action(
        "evidence:oversize:1", artifact=artifact(oversize_body, "artifact:oversize")
    )
    await submit(lane, oversize_action, "evidence:key:oversize")
    oversize = await s.client.get(
        evidence_url("evidence:oversize:1", "artifact:oversize"), headers=s.headers("reviewer")
    )
    assert oversize.status_code == 422 and oversize.json()["code"] == "evidence_too_large"
    # The size ceiling is enforced before the host reader is asked for bytes.
    assert lane.host.reads == reads_before


async def test_revocation_during_a_paused_read_reauthorizes_before_return(evidence_stack):
    s = evidence_stack
    lane = s.lane
    await submit(lane, lane.action(), "evidence:key:1")
    lane.host.read_started = asyncio.Event()
    lane.host.read_release = asyncio.Event()

    request = asyncio.create_task(
        s.client.get(
            evidence_url("evidence:1", "artifact:report"), headers=s.headers("reviewer")
        )
    )
    await asyncio.wait_for(lane.host.read_started.wait(), timeout=5)
    # The first authorization passed; the principal is revoked while the host is reading.
    await lane.service.register_principal(
        lane.admin, lane.reviewer.model_copy(update={"disabled": True})
    )
    lane.host.read_release.set()
    response = await asyncio.wait_for(request, timeout=5)
    assert response.status_code == 403
    assert lane.body.decode() not in response.text


async def test_reviewer_console_renders_evidence_as_escaped_text(evidence_stack):
    s = evidence_stack
    page = await s.client.get("/review")
    assert page.status_code == 200 and 'id="evidence-content"' in page.text
    assert 'id="token"' in page.text

    script = await s.client.get("/review/app.js")
    assert script.status_code == 200
    body = script.text
    assert 'byId("evidence-content").textContent = content.content_utf8' in body
    assert "innerHTML" not in body
    # A deep link renders the queue and detail view but never approves on load.
    linked = await s.client.get("/review/evidence:1")
    assert linked.status_code == 200 and "decision" in linked.text
