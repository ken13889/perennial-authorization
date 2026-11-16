"""Durable AAP request, consume and notification journal in our own database.

All mutations are short local transactions. No network operation holds a lock.
The core database's owner transaction fence also serializes racing dispatchers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from continuum_authorization_contracts import ActionEnvelope, canonical_bytes, content_digest
from sqlalchemy import or_, select

from .errors import ProviderConflict, ProviderError
from .models import ApprovalRequest, CreateApprovalRequest, RequestResolvedEvent
from .webhooks import VerifiedWebhook

if TYPE_CHECKING:
    from continuum_authorization.persistence.database import Database


@dataclass(frozen=True)
class ProviderRecord:
    owner_id: str
    request_id: str
    provider_id: str
    action_sha256: str
    instance_id: str
    idempotency_key: str
    request_body: dict
    upstream_request_id: str | None
    execution_id: str | None
    consume_key: str | None
    consumption: dict | None
    last_response: dict | None
    state: str
    poll_after: datetime | None
    poll_attempts: int
    poll_error: str | None

    @property
    def action(self) -> ActionEnvelope:
        action = ActionEnvelope.model_validate(self.request_body["arguments"])
        if content_digest(action) != self.action_sha256:
            raise ProviderConflict("Retained AAP request no longer matches the immutable action")
        return action


def _record(row) -> ProviderRecord:
    # Deep copies close the Pydantic shallow-frozen/SQLAlchemy mutable JSON boundary.
    import json

    def copied(value):
        return json.loads(json.dumps(value)) if value is not None else None

    return ProviderRecord(
        owner_id=row.owner_id,
        request_id=row.request_id,
        provider_id=row.provider_id,
        action_sha256=row.action_sha256,
        instance_id=row.instance_id,
        idempotency_key=row.idempotency_key,
        request_body=copied(row.request_body),
        upstream_request_id=row.upstream_request_id,
        execution_id=row.execution_id,
        consume_key=row.consume_key,
        consumption=copied(row.consumption),
        last_response=copied(row.last_response),
        state=row.state,
        poll_after=row.poll_after,
        poll_attempts=row.poll_attempts,
        poll_error=row.poll_error,
    )


class ProviderJournal:
    def __init__(self, database: Database) -> None:
        self.database = database

    async def get(self, owner_id: str, request_id: str) -> ProviderRecord | None:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.sessions() as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            return _record(row) if row else None

    async def prepare(
        self,
        owner_id: str,
        action: ActionEnvelope,
        *,
        provider_id: str,
        instance_id: str,
        key: str,
        body: CreateApprovalRequest,
    ) -> ProviderRecord:
        from continuum_authorization.persistence.models import ProviderRequest

        if action.actor.owner_id != owner_id:
            raise ProviderError(
                "provider_owner_mismatch", "Provider action belongs to another owner", status=403
            )
        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, action.request_id))
            if row:
                if (
                    row.action_sha256 != content_digest(action)
                    or row.provider_id != provider_id
                    or row.instance_id != instance_id
                    or row.idempotency_key != key
                ):
                    raise ProviderConflict()
                return _record(row)
            row = ProviderRequest(
                owner_id=owner_id,
                request_id=action.request_id,
                provider_id=provider_id,
                instance_id=instance_id,
                action_sha256=content_digest(action),
                idempotency_key=key,
                request_sha256=content_digest(body.wire()),
                request_body=body.wire(),
                state="prepared",
                updated_at=datetime.now(UTC),
                poll_attempts=0,
            )
            session.add(row)
            await session.flush()
            return _record(row)

    async def save_response(
        self, owner_id: str, request_id: str, response: ApprovalRequest
    ) -> ProviderRecord:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is None:
                raise ProviderError("provider_request_missing", "Provider mapping does not exist", status=404)
            if canonical_bytes(response.submitted_fields()) != canonical_bytes(row.request_body):
                raise ProviderConflict("AAP returned changed tool, arguments, timeout or runtime context")
            if row.upstream_request_id and row.upstream_request_id != str(response.id):
                raise ProviderConflict("AAP changed the provider request identity")
            if row.last_response:
                previous = ApprovalRequest.model_validate(row.last_response)
                if previous.created_at != response.created_at or previous.deadline_at != response.deadline_at:
                    raise ProviderConflict("AAP changed immutable request timestamps")
                if previous.decision and previous.decision != response.decision:
                    raise ProviderConflict("AAP changed an immutable terminal decision")
                if previous.consumption:
                    if (
                        response.consumption is None
                        or response.consumption.consumed_at != previous.consumption.consumed_at
                        or previous.consumption.outcome
                        and previous.consumption.outcome != response.consumption.outcome
                    ):
                        raise ProviderConflict("AAP changed an immutable consumption or outcome")
            row.upstream_request_id = str(response.id)
            row.last_response = response.wire()
            row.poll_error = None
            row.poll_attempts = 0
            row.poll_after = None
            if response.consumption:
                # Fetch alone cannot prove that this adapter owns the consume key.
                # Only save_consumption marks a same-key POST response as owned.
                if row.state == "consumed":
                    row.consumption = response.consumption.wire()
            elif row.state == "prepared":
                row.state = "submitted"
            row.updated_at = datetime.now(UTC)
            await session.flush()
            return _record(row)

    async def begin_consumption(
        self, owner_id: str, request_id: str, execution_id: str, consume_key: str
    ) -> ProviderRecord:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is None:
                raise ProviderError("provider_request_missing", "Provider mapping does not exist", status=404)
            if row.execution_id and (row.execution_id != execution_id or row.consume_key != consume_key):
                raise ProviderConflict("Another execution attempt already owns provider consumption")
            if row.execution_id is None:
                row.execution_id = execution_id
                row.consume_key = consume_key
                row.state = "consume_prepared"
                row.updated_at = datetime.now(UTC)
            await session.flush()
            return _record(row)

    async def save_consumption(
        self, owner_id: str, request_id: str, execution_id: str, response: ApprovalRequest
    ) -> ProviderRecord:
        await self.save_response(owner_id, request_id, response)
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is None or row.execution_id != execution_id or not row.consume_key:
                raise ProviderConflict("Consumption was not prepared for this exact execution")
            if response.consumption is None:
                raise ProviderConflict("Provider response lacks consumption proof")
            row.consumption = response.consumption.wire()
            row.state = "consumed"
            row.updated_at = datetime.now(UTC)
            await session.flush()
            return _record(row)

    async def mark_consume_uncertain(self, owner_id: str, request_id: str, execution_id: str) -> None:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is None or row.execution_id != execution_id:
                raise ProviderConflict()
            if row.state != "consumed":
                row.state = "consume_uncertain"
                row.updated_at = datetime.now(UTC)

    async def record_notification(self, owner_id: str, provider_id: str, verified: VerifiedWebhook) -> bool:
        """Returns True only on first durable insertion; exact duplicates are acknowledged."""
        import hashlib
        from uuid import uuid4

        from continuum_authorization.persistence.models import DeliveryOutbox, NotificationInbox

        event = verified.message
        async with self.database.transaction(owner_id) as session:
            row = await session.get(NotificationInbox, (owner_id, provider_id, str(event.id)))
            if row:
                if row.body_sha256 != verified.body_sha256 or row.instance_id != str(event.instance_id):
                    raise ProviderConflict(
                        "A notification ID was reused with different raw bytes or instance"
                    )
                return False
            session.add(
                NotificationInbox(
                    owner_id=owner_id,
                    provider_id=provider_id,
                    notification_id=str(event.id),
                    instance_id=str(event.instance_id),
                    body_sha256=verified.body_sha256,
                    payload=event.wire(),
                    received_at=verified.received_at,
                    processed=False,
                )
            )
            if isinstance(event, RequestResolvedEvent):
                logical = (
                    "aap-notification:"
                    + hashlib.sha256(f"{owner_id}:{provider_id}:{event.id}".encode()).hexdigest()
                )
                session.add(
                    DeliveryOutbox(
                        id=f"outbox:{uuid4().hex}",
                        owner_id=owner_id,
                        request_id=str(event.request_id),
                        kind="aap.notification",
                        logical_key=logical,
                        payload={"provider_id": provider_id, "notification_id": str(event.id)},
                        state="pending",
                        attempts=0,
                        available_at=verified.received_at,
                        lease_fence=0,
                    )
                )
            return True

    async def find_upstream(
        self, owner_id: str, provider_id: str, instance_id: str, upstream_request_id: str
    ) -> ProviderRecord | None:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.sessions() as session:
            row = await session.scalar(
                select(ProviderRequest).where(
                    ProviderRequest.owner_id == owner_id,
                    ProviderRequest.provider_id == provider_id,
                    ProviderRequest.instance_id == instance_id,
                    ProviderRequest.upstream_request_id == upstream_request_id,
                )
            )
            return _record(row) if row else None

    async def pending(
        self, owner_id: str, provider_id: str, *, limit: int = 100, now: datetime | None = None
    ) -> list[ProviderRecord]:
        from continuum_authorization.persistence.models import Action, ProviderRequest

        if not 1 <= limit <= 500:
            raise ValueError("Provider poll limit must be between 1 and 500")
        async with self.database.sessions() as session:
            rows = (
                await session.scalars(
                    select(ProviderRequest)
                    .join(
                        Action,
                        (Action.owner_id == ProviderRequest.owner_id)
                        & (Action.request_id == ProviderRequest.request_id),
                    )
                    .where(
                        ProviderRequest.owner_id == owner_id,
                        ProviderRequest.provider_id == provider_id,
                        Action.state == "pending",
                        or_(
                            ProviderRequest.poll_after.is_(None),
                            ProviderRequest.poll_after <= (now or datetime.now(UTC)),
                        ),
                        or_(ProviderRequest.poll_error.is_(None), ProviderRequest.poll_after.is_not(None)),
                    )
                    .order_by(ProviderRequest.updated_at, ProviderRequest.request_id)
                    .limit(limit)
                )
            ).all()
            return [_record(row) for row in rows]

    async def schedule_poll(
        self, owner_id: str, request_id: str, *, now: datetime, delay_seconds: float = 5
    ) -> None:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is not None:
                row.poll_after = now + timedelta(seconds=delay_seconds)
                row.poll_attempts = 0
                row.poll_error = None

    async def record_poll_error(
        self, owner_id: str, request_id: str, error: Exception, *, now: datetime
    ) -> None:
        from continuum_authorization.persistence.models import ProviderRequest

        async with self.database.transaction(owner_id) as session:
            row = await session.get(ProviderRequest, (owner_id, request_id))
            if row is None:
                return
            row.poll_attempts += 1
            row.poll_error = str(getattr(error, "code", "provider_poll_failed"))[:256]
            status = getattr(error, "status_code", getattr(error, "status", 500))
            retryable = bool(getattr(error, "retryable", False)) or status >= 500 or status == 429
            if retryable:
                delay = max(
                    min(300, 2 ** min(row.poll_attempts, 8)), getattr(error, "retry_after", None) or 0
                )
                row.poll_after = now + timedelta(seconds=delay)
            else:
                # Error + no next poll means a visible hold until authenticated retry.
                row.poll_after = None
            row.updated_at = now

    async def retry_poll(self, owner_id: str, request_id: str, *, session=None) -> None:
        """Trusted journal primitive; public callers use the admin runtime method."""
        if session is None:
            async with self.database.transaction(owner_id) as current:
                await self.retry_poll(owner_id, request_id, session=current)
            return
        from continuum_authorization.persistence.models import ProviderRequest

        row = await session.get(ProviderRequest, (owner_id, request_id))
        if row is None:
            raise ProviderError("provider_request_missing", "Provider mapping does not exist", status=404)
        row.poll_after = None
        row.poll_attempts = 0
        row.poll_error = None
