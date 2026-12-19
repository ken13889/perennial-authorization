import asyncio
import hashlib
import json
from datetime import UTC, datetime
from urllib.parse import quote
from uuid import uuid4

import httpx
import pytest
from perennial_authorization_contracts import ActionEnvelope, canonical_bytes, content_digest
from sqlalchemy import select

from perennial_authorization.api.app import create_app
from perennial_authorization.api.auth import DevelopmentTokenBackend
from perennial_authorization.development import DevelopmentHost
from perennial_authorization.persistence.models import ApiCredential
from perennial_authorization.service import AuthorizationService


async def submit(stack, *, action=None, key="observer:proposal:1"):
    return await stack.client.post(
        "/v1/actions",
        json=action or stack.action,
        headers={**stack.headers("requester"), "Idempotency-Key": key},
    )


async def approve(stack, receipt):
    return await stack.client.post(
        f"/v1/actions/{quote(receipt['request_id'], safe='')}/decision",
        headers=stack.headers("reviewer"),
        json={
            "action_sha256": receipt["action_sha256"],
            "expected_revision": receipt["revision"],
            "decision": "approved",
            "reason": "Inspected exact action and evidence.",
        },
    )


async def test_http_observer_review_dispatch_receipt_and_restart(api_stack):
    s = api_stack
    response = await submit(s)
    assert response.status_code == 200
    pending = response.json()
    assert pending["state"] == "pending" and pending["decision"] is None
    detail = await s.client.get("/v1/actions/approval_demo/detail", headers=s.headers("reviewer"))
    action = ActionEnvelope.model_validate(detail.json()["action"])
    assert canonical_bytes(action) == canonical_bytes(ActionEnvelope.model_validate(s.action))
    assert content_digest(action) == pending["action_sha256"]
    decision = await approve(s, pending)
    assert decision.status_code == 200 and decision.json()["state"] == "approved"
    repeated = await approve(s, pending)
    assert repeated.json() == decision.json()
    claim = {
        "execution_id": "execution:observer:1",
        "action_sha256": pending["action_sha256"],
        "expected_target_revision": "demo_release_1",
    }
    assert (
        await s.client.post("/v1/actions/approval_demo/claim", json=claim, headers=s.headers("executor"))
    ).status_code == 200
    started = await s.client.post(
        "/v1/actions/approval_demo/dispatch", json=claim, headers=s.headers("executor")
    )
    started_body = started.json()
    assert started.status_code == 200 and started_body["dispatch_fence"].startswith("fence:")
    assert started_body["execution_id"] == claim["execution_id"]
    assert started_body["action_sha256"] == pending["action_sha256"]
    # A second dispatcher cannot use the same claim to begin another effect.
    assert (
        await s.client.post("/v1/actions/approval_demo/dispatch", json=claim, headers=s.headers("executor"))
    ).status_code == 409
    receipt = {
        "execution_id": claim["execution_id"],
        "request_id": action.request_id,
        "action_sha256": pending["action_sha256"],
        "state": "succeeded",
        "recorded_at": datetime.now(UTC).isoformat(),
    }
    completed = await s.client.post(
        "/v1/actions/approval_demo/execution", json=receipt, headers=s.headers("executor")
    )
    assert completed.status_code == 200 and completed.json()["execution_state"] == "succeeded"
    assert (
        await s.client.post(
            "/v1/actions/approval_demo/execution", json=receipt, headers=s.headers("executor")
        )
    ).json() == completed.json()
    page = (await s.client.get("/v1/decisions", headers=s.headers("requester"))).json()
    assert [d["request_id"] for d in page["decisions"]] == [action.request_id]
    assert (
        await s.client.get(
            "/v1/decisions", params={"after": page["next_cursor"]}, headers=s.headers("requester")
        )
    ).json()["decisions"] == []
    restarted = AuthorizationService(s.db, host=DevelopmentHost(s.directory), cursor_secret=b"t" * 32)
    principal = await s.backend.authenticate(s.tokens["requester"])
    assert (await restarted.get(principal, action.request_id)).execution_state == "succeeded"


async def test_review_console_exposes_bounded_continuation(api_stack):
    s = api_stack
    page = await s.client.get("/review")
    assert page.status_code == 200 and 'id="more"' in page.text
    script = (await s.client.get("/review/app.js")).text
    assert "next_cursor" in script and 'query.set("after"' in script
    assert "loadMore" in script and "queueGeneration" in script
    # An empty scan slice must not be described as an exhausted queue.
    assert "no reviews you can access" in script


async def test_http_pending_page_cursor_and_scan_budget(api_stack):
    s = api_stack
    await submit(s)
    page = (await s.client.get("/v1/reviews", headers=s.headers("reviewer"))).json()
    assert [item["request_id"] for item in page["items"]] == ["approval_demo"]
    assert page["scanned"] == 1 and page["next_cursor"] is None
    endless = await s.client.get(
        "/v1/reviews",
        params={"limit": 1, "after": "not-a-cursor"},
        headers=s.headers("reviewer"),
    )
    assert endless.status_code == 422 and endless.json()["code"] == "invalid_cursor"
    bad_budget = await s.client.get(
        "/v1/reviews", params={"limit": 10, "scan_budget": 1}, headers=s.headers("reviewer")
    )
    assert bad_budget.status_code == 422 and bad_budget.json()["code"] == "invalid_scan_budget"


async def test_http_authentication_forgery_and_safe_errors(api_stack):
    s = api_stack
    unauthenticated = await s.client.get("/v1/decisions")
    assert unauthenticated.status_code == 401
    assert set(unauthenticated.json()) == {"code", "message", "operation_id", "retryable"}
    assert unauthenticated.headers["www-authenticate"] == "Bearer"
    forged = {**s.action, "actor": {**s.action["actor"], "owner_id": "other_owner"}}
    assert (await submit(s, action=forged)).status_code == 403
    invalid = {**s.action, "secret-extra-field": "sensitive-test-secret"}
    response = await submit(s, action=invalid)
    assert response.status_code == 422 and "sensitive-test-secret" not in response.text
    assert (
        await s.client.post("/v1/actions", json=s.action, headers=s.headers("requester"))
    ).status_code == 422
    assert (await s.client.get("/v1/actions/missing", headers=s.headers("requester"))).status_code == 404


async def test_http_immutable_proposal_and_opposite_decision(api_stack):
    s = api_stack
    pending = (await submit(s)).json()
    changed = {**s.action, "payload": {"release": "different"}}
    assert (await submit(s, action=changed)).status_code == 409
    assert (await submit(s)).json() == pending
    assert (await approve(s, pending)).status_code == 200
    opposite = await s.client.post(
        "/v1/actions/approval_demo/decision",
        headers=s.headers("reviewer"),
        json={
            "expected_revision": pending["revision"],
            "action_sha256": pending["action_sha256"],
            "decision": "denied",
            "reason": "Conflicting decision",
        },
    )
    assert opposite.status_code == 409


async def test_credential_hash_rotation_revocation_and_kind_ceiling(api_stack):
    s = api_stack
    admin = await s.backend.authenticate(s.tokens["admin"])
    # Even an admin principal's service-kind token cannot gain administrative scope.
    key_id, service_token = await s.backend.issue(admin, admin.principal_id, "service")
    limited = await s.backend.authenticate(service_token)
    assert "admin" not in limited.scopes
    response = await s.client.post(
        "/v1/admin/principals",
        headers={"Authorization": "Bearer " + service_token},
        json=admin.model_dump(mode="json"),
    )
    assert response.status_code == 403
    async with s.db.sessions() as session:
        stored = await session.scalar(select(ApiCredential).where(ApiCredential.key_id == key_id))
        assert stored.token_sha256 == hashlib.sha256(service_token.encode()).hexdigest()
        assert service_token not in repr(stored.__dict__)
    await s.backend.revoke(admin, key_id)
    response = await s.client.get("/v1/capabilities", headers={"Authorization": "Bearer " + service_token})
    assert response.status_code == 401
    with pytest.raises(ValueError):
        DevelopmentTokenBackend(
            s.service, {"token": (admin.owner_id, admin.principal_id)}, environment="production"
        )


async def test_browser_mutations_body_bound_and_security_headers(api_stack):
    s = api_stack
    cross_origin = await s.client.post(
        "/v1/actions",
        json=s.action,
        headers={**s.headers("requester"), "Idempotency-Key": "new", "Origin": "https://untrusted.invalid"},
    )
    assert cross_origin.status_code == 403
    too_large = await s.client.post(
        "/v1/actions", content=b"x" * (s.settings.max_body_bytes + 1), headers=s.headers("requester")
    )
    assert too_large.status_code == 413
    page = await s.client.get("/review")
    assert page.status_code == 200 and "default-src 'self'" in page.headers["content-security-policy"]
    assert page.headers["x-frame-options"] == "DENY"
    assert (await s.client.get("/review/approval_demo")).status_code == 200
    assert (await s.client.get("/review/app.js")).status_code == 200
    assert (await s.client.get("/metrics", headers=s.headers("requester"))).status_code == 403
    assert (await s.client.get("/metrics", headers=s.headers("admin"))).status_code == 200


async def test_http_timeout_does_not_extend_review_or_authenticate(api_stack):
    s = api_stack

    class SlowIdentity:
        async def authenticate(self, token):
            await asyncio.sleep(0.1)
            raise AssertionError("The technical HTTP deadline must cancel authentication")

    application = create_app(
        s.service, SlowIdentity(), settings=s.settings.model_copy(update={"request_timeout_seconds": 0.02})
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        response = await client.post(
            "/v1/actions", json=s.action, headers={**s.headers("requester"), "Idempotency-Key": "timed-out"}
        )
        assert response.status_code == 503 and response.json()["code"] == "request_timeout"
    queue = (await s.client.get("/v1/reviews", headers=s.headers("reviewer"))).json()
    assert queue == {"items": [], "next_cursor": None, "scanned": 0}


async def test_duplicate_authentication_headers_rejected(api_stack):
    response = await api_stack.client.get(
        "/v1/capabilities",
        headers=[
            ("Authorization", "Bearer " + api_stack.tokens["admin"]),
            ("Authorization", "Bearer " + api_stack.tokens["requester"]),
        ],
    )
    assert response.status_code == 400


async def test_openapi_frozen_wire_shapes_and_provider_default(api_stack):
    schema = api_stack.app.openapi()
    assert schema["components"]["schemas"]["ActionEnvelope"]["additionalProperties"] is False
    assert {"ActionReceipt", "ReviewCommand", "ClaimReceipt", "ExecutionReceipt", "ErrorResponse"}.issubset(
        schema["components"]["schemas"]
    )
    capabilities = await api_stack.client.get("/v1/capabilities", headers=api_stack.headers("requester"))
    assert capabilities.json()["supports_nonexpiring_review"] is True
    assert (await api_stack.client.get("/health/ready")).status_code == 200


async def test_http_cancellation_and_approved_execution_hold(api_stack):
    s = api_stack
    pending = (await submit(s)).json()
    await approve(s, pending)
    hold = await s.client.post(
        "/v1/admin/actions/approval_demo/hold",
        headers=s.headers("admin"),
        json={"active": True, "reason": "Operator revoked deployment permission."},
    )
    assert hold.status_code == 200 and hold.json()["state"] == "approved"
    claim = await s.client.post(
        "/v1/actions/approval_demo/claim",
        headers=s.headers("executor"),
        json={
            "execution_id": "blocked",
            "action_sha256": pending["action_sha256"],
            "expected_target_revision": "demo_release_1",
        },
    )
    assert claim.status_code == 409
    other = {**s.action, "request_id": "approval_cancel"}
    receipt = (await submit(s, action=other, key="cancel-test")).json()
    cancelled = await s.client.post(
        "/v1/actions/approval_cancel/cancel",
        headers=s.headers("requester"),
        json={"expected_revision": receipt["revision"], "reason": "Withdrawn by requester."},
    )
    assert cancelled.status_code == 200 and cancelled.json()["state"] == "cancelled"


@pytest.mark.parametrize(
    "request_id", ["approval/namespace/1", "approval/detail", "approval/decision", "approval/../different"]
)
async def test_http_namespaced_identifier_with_slash(api_stack, request_id):
    s = api_stack
    action = {**s.action, "request_id": request_id}
    receipt = (await submit(s, action=action)).json()
    encoded = quote(action["request_id"], safe="")
    assert (await s.client.get(f"/v1/actions/{encoded}", headers=s.headers("requester"))).json() == receipt
    assert (await approve(s, receipt)).status_code == 200


async def test_exact_evidence_can_be_inspected_and_tampering_is_blocked(api_stack):
    s = api_stack
    await submit(s)
    response = await s.client.get(
        "/v1/actions/approval_demo/evidence/artifact_demo", headers=s.headers("reviewer")
    )
    assert response.status_code == 200
    body = response.json()["content_utf8"].encode()
    assert hashlib.sha256(body).hexdigest() == s.action["evidence"][0]["sha256"]
    assert json.loads(body)["passed"] is True
    (s.directory / "evidence.json").write_bytes(b"changed evaluation results")
    changed = await s.client.get(
        "/v1/actions/approval_demo/evidence/artifact_demo", headers=s.headers("reviewer")
    )
    assert changed.status_code == 409
    assert "changed evaluation results" not in changed.text
    assert (
        await s.client.get("/v1/actions/approval_demo/evidence/missing", headers=s.headers("reviewer"))
    ).status_code == 404


async def test_callback_preserves_duplicate_signature_headers_for_verifier(api_stack):
    s = api_stack
    seen = []

    async def handler(route, headers, body):
        seen.extend(headers)
        return {"challenge": "configured-challenge"}

    app = create_app(s.service, s.backend, settings=s.settings, callback_handler=handler)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/v1/providers/route/notifications",
            content=b"{}",
            headers=[
                ("webhook-signature", "v1,one"),
                ("webhook-signature", "v1,two"),
            ],
        )
        assert response.status_code == 200
    assert [v for k, v in seen if k == "webhook-signature"] == ["v1,one", "v1,two"]


async def test_provider_registration_is_explicit_finite_and_rejects_partial_callbacks(api_stack):
    s = api_stack
    registration = {
        "provider_id": "aap_demo",
        "instance_id": str(uuid4()),
        "base_url": "https://aap.example.invalid",
        "credential_ref": "env:AUTH_SECRET_AAP_TEST",
    }
    incomplete = await s.client.post(
        "/v1/admin/providers",
        headers=s.headers("admin"),
        json={**registration, "registration_id": str(uuid4())},
    )
    assert incomplete.status_code == 422
    registered = await s.client.post("/v1/admin/providers", headers=s.headers("admin"), json=registration)
    assert registered.status_code == 200 and registered.json()["reload_required"] is True
    changed = await s.client.post(
        "/v1/admin/providers", headers=s.headers("admin"), json={**registration, "instance_id": str(uuid4())}
    )
    assert changed.status_code == 409
    policy = {
        "revision": "policy_aap",
        "rules": [
            {
                "rule_id": "finite_review",
                "effect": "review",
                "reason": "Explicit finite provider",
                "provider_id": "aap_demo",
            }
        ],
    }
    assert (
        await s.client.post("/v1/admin/policies", headers=s.headers("admin"), json=policy)
    ).status_code == 200
    response = await submit(s, action={**s.action, "policy_revision": "policy_aap"})
    assert response.status_code == 422 and response.json()["code"] == "unsupported_capability"
