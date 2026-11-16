from datetime import UTC, datetime

from sqlalchemy import select
from test_api import submit

from continuum_authorization.notifications.routes import enqueue_notification
from continuum_authorization.persistence.models import DeliveryOutbox, EvidencePin
from continuum_authorization.workers.runner import AuthorizationWorker


async def test_worker_pins_evidence_without_expiring_review_or_sending_messages(api_stack):
    s = api_stack
    await submit(s)
    result = await AuthorizationWorker(s.service).run_once()
    assert result.completed == 1 and result.expired == 0
    async with s.db.sessions() as session:
        pins = (await session.scalars(select(EvidencePin))).all()
        assert pins and all(pin.state == "held" for pin in pins)
        jobs = (await session.scalars(select(DeliveryOutbox))).all()
        assert {job.kind for job in jobs} == {"evidence.pin"}
    requester = await s.backend.authenticate(s.tokens["requester"])
    assert (await s.service.get(requester, "approval_demo")).state == "pending"


async def test_notifications_require_explicit_route_and_deduplicate(api_stack):
    s = api_stack
    await submit(s)
    calls = []

    class Route:
        async def deliver(self, delivery_id, owner_id, request_id, payload):
            calls.append((delivery_id, owner_id, request_id, payload))

    routes = {"configured_test_route": Route()}
    admin = await s.backend.authenticate(s.tokens["admin"])
    one = await enqueue_notification(
        s.service,
        admin,
        route_id="configured_test_route",
        request_id="approval_demo",
        registered_routes=routes,
    )
    two = await enqueue_notification(
        s.service,
        admin,
        route_id="configured_test_route",
        request_id="approval_demo",
        registered_routes=routes,
    )
    assert one == two
    worker = AuthorizationWorker(s.service, notification_routes=routes)
    await worker.run_once()
    await worker.run_once()
    assert len(calls) == 1 and calls[0][0] == one
    assert set(calls[0][3]) == {"route_id", "request_id", "revision", "action_sha256"}


async def test_provider_outage_retains_same_durable_job_and_never_allows(api_stack):
    s = api_stack
    await submit(s)
    async with s.db.transaction("owner_demo") as session:
        session.add(
            DeliveryOutbox(
                id="provider_fixture",
                owner_id="owner_demo",
                request_id="approval_demo",
                kind="provider.submit",
                logical_key="provider_fixture",
                payload={"provider_id": "unconfigured"},
                state="pending",
                attempts=0,
                lease_fence=0,
                available_at=datetime.now(UTC),
            )
        )
    result = await AuthorizationWorker(s.service).run_once()
    assert result.deferred == 1
    async with s.db.sessions() as session:
        job = await session.get(DeliveryOutbox, "provider_fixture")
        assert job.state == "pending" and job.attempts == 1
        assert job.last_error == "provider_unconfigured" and job.lease_until is None
    requester = await s.backend.authenticate(s.tokens["requester"])
    assert (await s.service.get(requester, "approval_demo")).state == "pending"


async def test_explicit_retention_release_runs_through_worker(api_stack):
    s = api_stack
    pending = (await submit(s)).json()
    endpoint = "/v1/admin/actions/approval_demo/release-evidence"
    assert (
        await s.client.post(endpoint, json={"reason": "Retention review"}, headers=s.headers("admin"))
    ).status_code == 409
    cancelled = await s.client.post(
        "/v1/actions/approval_demo/cancel",
        headers=s.headers("requester"),
        json={"expected_revision": pending["revision"], "reason": "Withdrawn before effect."},
    )
    assert cancelled.status_code == 200
    requested = await s.client.post(
        endpoint, json={"reason": "Explicit completed retention review."}, headers=s.headers("admin")
    )
    assert requested.status_code == 200
    await AuthorizationWorker(s.service).run_once()
    async with s.db.sessions() as session:
        pins = (await session.scalars(select(EvidencePin))).all()
        assert pins and all(pin.state == "released" for pin in pins)
