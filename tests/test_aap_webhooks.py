"""Exact Standard Webhooks v1 raw-byte verification and durable ingress."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from continuum_authorization.persistence.database import Database
from continuum_authorization.persistence.models import DeliveryOutbox, NotificationInbox
from continuum_authorization.providers import ProviderError, ProviderJournal
from continuum_authorization.providers.registry import CallbackRegistration, ProviderRuntime
from continuum_authorization.providers.webhooks import decode_signing_secret, verify_webhook

INSTANCE = UUID("b29a43a7-1949-4b9f-9d61-b7ae66f85d31")
REQUEST = UUID("7ab8c8ec-7b2d-4fd6-9b52-752f9515eb71")
REGISTRATION = UUID("8246931c-4ce0-4c15-a94a-e9c078ad06e2")
KEY = bytes(range(32))
SECRET = "whsec_" + base64.b64encode(KEY).decode()
NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


def event(*, verification=False, now=NOW):
    payload = {
        "id": str(uuid4()),
        "type": "request.resolved",
        "instance_id": str(INSTANCE),
        "request_id": str(REQUEST),
        "created_at": now.isoformat().replace("+00:00", "Z"),
    }
    if verification:
        payload.pop("request_id")
        payload.update(type="webhook.verification", registration_id=str(REGISTRATION), challenge=str(uuid4()))
    return payload


def signed(payload, *, now=NOW, key=KEY, raw=None):
    raw = raw if raw is not None else json.dumps(payload, separators=(",", ":")).encode()
    timestamp = str(int(now.timestamp()))
    data = payload["id"].encode() + b"." + timestamp.encode() + b"." + raw
    signature = base64.b64encode(hmac.digest(key, data, "sha256")).decode()
    return raw, {
        "webhook-id": payload["id"],
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + signature,
    }


def verify(raw, headers, **kwargs):
    return verify_webhook(
        raw, headers, signing_secrets=[SECRET], expected_instance_id=INSTANCE, now=NOW, **kwargs
    )


def test_valid_signature_uses_exact_raw_bytes():
    payload = event()
    raw, headers = signed(payload, raw=json.dumps(payload, indent=2).encode())
    result = verify(raw, headers)
    assert str(result.message.id) == payload["id"]
    assert result.body_sha256 == hashlib.sha256(raw).hexdigest()
    with pytest.raises(ProviderError) as error:
        verify(json.dumps(payload).encode(), headers)
    assert error.value.status == 401


@pytest.mark.parametrize(
    "mutation", ["signature", "id", "timestamp", "body", "future", "old", "nonascii_signature"]
)
def test_altered_or_stale_authentication_rejected(mutation):
    payload = event()
    raw, headers = signed(payload)
    if mutation == "signature":
        headers["webhook-signature"] = "v1," + base64.b64encode(b"x" * 32).decode()
    elif mutation == "id":
        headers["webhook-id"] = str(uuid4())
    elif mutation == "timestamp":
        headers["webhook-timestamp"] = "not-a-number"
    elif mutation == "body":
        raw += b" "
    elif mutation == "future":
        raw, headers = signed(payload, now=NOW + timedelta(seconds=301))
    elif mutation == "old":
        raw, headers = signed(payload, now=NOW - timedelta(seconds=301))
    else:
        headers["webhook-signature"] = "v1,\u2603"
    with pytest.raises(ProviderError) as error:
        verify(raw, headers)
    assert error.value.status == 401


def test_signature_checked_before_json_and_body_limits_apply():
    raw, headers = signed(event(), raw=b"definitely not json")
    with pytest.raises(ProviderError) as error:
        verify(raw, headers)
    assert error.value.status == 400
    headers["webhook-signature"] = "v1,invalid"
    with pytest.raises(ProviderError) as error:
        verify(raw, headers)
    assert error.value.status == 401
    with pytest.raises(ProviderError) as error:
        verify(b"x" * 65_537, headers)
    assert error.value.status == 413


def test_header_and_body_ids_must_be_identical():
    payload = event()
    raw = json.dumps({**payload, "id": str(uuid4())}).encode()
    raw, headers = signed(payload, raw=raw)
    with pytest.raises(ProviderError) as error:
        verify(raw, headers)
    assert error.value.status == 400


def test_wrong_instance_and_registration_fail_closed():
    raw, headers = signed({**event(), "instance_id": str(uuid4())})
    with pytest.raises(ProviderError) as error:
        verify(raw, headers)
    assert error.value.status == 403
    raw, headers = signed(event(verification=True))
    with pytest.raises(ProviderError) as error:
        verify(raw, headers, expected_registration_id=uuid4())
    assert error.value.status == 403


def test_verification_challenge_only_for_preconfigured_registration():
    payload = event(verification=True)
    raw, headers = signed(payload)
    result = verify_webhook(
        raw,
        headers,
        signing_secrets=[SECRET],
        expected_instance_id=None,
        expected_registration_id=REGISTRATION,
        now=NOW,
    )
    assert result.verification_response == {"challenge": payload["challenge"]}
    raw, headers = signed(event())
    with pytest.raises(ProviderError):
        verify_webhook(raw, headers, signing_secrets=[SECRET], expected_instance_id=None, now=NOW)


def test_rotation_accepts_valid_v1_signature_without_trusting_unknown_versions():
    raw, headers = signed(event())
    headers["webhook-signature"] = "v2,unsupported v1,invalid " + headers["webhook-signature"]
    new_secret = "whsec_" + base64.b64encode(b"z" * 32).decode()
    result = verify_webhook(
        raw, headers, signing_secrets=[new_secret, SECRET], expected_instance_id=INSTANCE, now=NOW
    )
    assert result.message.type == "request.resolved"
    with pytest.raises(ProviderError):
        verify_webhook(raw, headers, signing_secrets=[new_secret], expected_instance_id=INSTANCE, now=NOW)


def test_duplicate_authentication_headers_rejected():
    raw, headers = signed(event())
    items = list(headers.items()) + [("Webhook-ID", headers["webhook-id"])]
    with pytest.raises(ProviderError, match="duplicate"):
        verify(raw, items)


@pytest.mark.parametrize(
    "secret", ["not-prefixed", "whsec_bad", "whsec_" + base64.b64encode(b"x" * 31).decode()]
)
def test_secret_format_requires_exact_32_canonical_bytes(secret):
    with pytest.raises(ValueError):
        decode_signing_secret(secret)


async def test_inbox_dedup_is_durable_and_outbox_is_atomic(tmp_path):
    path = tmp_path / "callbacks.db"
    database = Database(f"sqlite+aiosqlite:///{path}", allow_sqlite=True)
    await database.migrate()
    journal = ProviderJournal(database)
    payload = event()
    raw, headers = signed(payload)
    verified = verify(raw, headers)
    assert await journal.record_notification("owner", "withhuman", verified)
    assert not await journal.record_notification("owner", "withhuman", verified)
    async with database.sessions() as session:
        inbox = (await session.scalars(select(NotificationInbox))).all()
        outbox = (await session.scalars(select(DeliveryOutbox))).all()
        assert len(inbox) == len(outbox) == 1
        assert outbox[0].kind == "aap.notification"
        assert outbox[0].payload["notification_id"] == payload["id"]
    await database.dispose()
    restarted = Database(f"sqlite+aiosqlite:///{path}", allow_sqlite=True)
    await restarted.check_ready()
    assert not await ProviderJournal(restarted).record_notification("owner", "withhuman", verified)
    changed_raw, changed_headers = signed(payload, raw=json.dumps(payload, indent=2).encode())
    with pytest.raises(ProviderError) as error:
        await ProviderJournal(restarted).record_notification(
            "owner", "withhuman", verify(changed_raw, changed_headers)
        )
    assert error.value.status == 409
    await restarted.dispose()


async def test_runtime_provisioning_challenge_needs_no_network_or_instance(tmp_path):
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'registration.db'}", allow_sqlite=True)
    await database.migrate()
    runtime = ProviderRuntime(SimpleNamespace(), database)
    route = CallbackRegistration(str(uuid4()), "owner", "withhuman", REGISTRATION, (SecretStr(SECRET),))
    runtime.register_verification(route)
    payload = event(verification=True, now=datetime.now(UTC))
    raw, headers = signed(payload, now=datetime.now(UTC))
    response = await runtime.callback_handler(route.route_id, headers, raw)
    assert response == {"challenge": payload["challenge"]}
    with pytest.raises(ProviderError) as error:
        await runtime.callback_handler(str(uuid4()), headers, raw)
    assert error.value.status == 404
    async with database.sessions() as session:
        assert await session.get(NotificationInbox, ("owner", "withhuman", payload["id"])) is not None
    await database.dispose()
