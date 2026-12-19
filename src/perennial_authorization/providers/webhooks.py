"""Standard Webhooks v1 verification for AAP's pinned notification contract.

A verified notification is only a pointer. The caller must commit it to the inbox
before acknowledging, then fetch the authoritative request with its instance key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from pydantic import SecretStr, ValidationError

from .errors import ProviderError
from .models import RequestResolvedEvent, WebhookVerification


@dataclass(frozen=True)
class VerifiedWebhook:
    message: RequestResolvedEvent | WebhookVerification
    body_sha256: str
    received_at: datetime

    @property
    def verification_response(self) -> dict[str, str] | None:
        if isinstance(self.message, WebhookVerification):
            return {"challenge": str(self.message.challenge)}
        return None


def decode_signing_secret(secret: SecretStr | str) -> bytes:
    text = secret.get_secret_value() if isinstance(secret, SecretStr) else secret
    if not text.startswith("whsec_"):
        raise ValueError("AAP signing secret must use the whsec_ prefix")
    try:
        raw = base64.b64decode(text[6:], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("AAP signing secret is not valid base64") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != text[6:]:
        raise ValueError("AAP signing secret must contain exactly 32 canonical base64 bytes")
    return raw


def _normalized_headers(headers: Mapping[str, str] | Sequence[tuple[str, str]]) -> dict[str, str]:
    values = headers.items() if isinstance(headers, Mapping) else headers
    normalized: dict[str, str] = {}
    for name, value in values:
        key = name.lower()
        if key not in {"webhook-id", "webhook-timestamp", "webhook-signature"}:
            continue
        if key in normalized:
            raise ProviderError("invalid_webhook", "Ambiguous duplicate webhook headers", status=401)
        normalized[key] = value
    return normalized


def verify_webhook(
    raw_body: bytes,
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
    *,
    signing_secrets: Sequence[SecretStr | str],
    expected_instance_id: UUID | str | None,
    expected_registration_id: UUID | str | None = None,
    now: datetime | None = None,
    max_body_bytes: int = 65_536,
) -> VerifiedWebhook:
    """Verify raw bytes before parsing, with a fixed five-minute replay window.

    Keys come only from trusted registration configuration. During rotation the
    caller may supply the active and retiring keys. Retire old keys explicitly;
    registration IDs and secrets in the request never configure this verifier.
    """
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        raise ValueError("An aware clock is required")
    if len(raw_body) > max_body_bytes:
        raise ProviderError("webhook_too_large", "Webhook body exceeds configured limit", status=413)
    if not signing_secrets or len(signing_secrets) > 3:
        raise ValueError("One to three configured webhook verification keys are required")
    normalized = _normalized_headers(headers)
    try:
        event_id = normalized["webhook-id"]
        timestamp = normalized["webhook-timestamp"]
        signatures = normalized["webhook-signature"]
        UUID(event_id)
        if not timestamp.isascii() or not timestamp.isdecimal() or len(timestamp) > 12:
            raise ValueError("Invalid timestamp")
        if abs(now.timestamp() - int(timestamp)) > 300:
            raise ValueError("Stale timestamp")
        if len(signatures) > 2048:
            raise ValueError("Too many signatures")
    except (KeyError, ValueError, OverflowError) as exc:
        raise ProviderError(
            "invalid_webhook_signature", "Invalid or stale webhook authentication", status=401
        ) from exc
    signed = event_id.encode("ascii") + b"." + timestamp.encode("ascii") + b"." + raw_body
    accepted = False
    candidates = [part[3:] for part in signatures.split(" ") if part.startswith("v1,") and part[3:].isascii()]
    for secret in signing_secrets:
        expected = base64.b64encode(hmac.digest(decode_signing_secret(secret), signed, "sha256")).decode(
            "ascii"
        )
        for candidate in candidates:
            # Compare all configured versions, so key position is not a timing signal.
            accepted |= hmac.compare_digest(expected, candidate)
    if not accepted:
        raise ProviderError("invalid_webhook_signature", "Invalid webhook signature", status=401)
    try:
        data = json.loads(raw_body)
        if not isinstance(data, dict) or data.get("id") != event_id:
            raise ValueError("Header and body event identities differ")
        if data.get("type") == "webhook.verification":
            message = WebhookVerification.model_validate(data)
            if expected_registration_id is None or message.registration_id != UUID(
                str(expected_registration_id)
            ):
                raise ProviderError(
                    "unexpected_webhook_registration", "Webhook registration is not configured", status=403
                )
        else:
            message = RequestResolvedEvent.model_validate(data)
            if expected_instance_id is None:
                raise ProviderError(
                    "unexpected_webhook_instance", "Webhook instance is not configured", status=403
                )
        if expected_instance_id is not None and message.instance_id != UUID(str(expected_instance_id)):
            raise ProviderError(
                "unexpected_webhook_instance",
                "Webhook instance does not match this owner and registration",
                status=403,
            )
    except (ValueError, ValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProviderError(
            "invalid_webhook", "Webhook body violates the pinned AAP contract", status=400
        ) from exc
    return VerifiedWebhook(message=message, body_sha256=hashlib.sha256(raw_body).hexdigest(), received_at=now)
