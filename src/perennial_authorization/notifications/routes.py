"""Notification channel contract and durable, explicit scheduling.

No channels are enabled by installation. A host configures exact recipients and
implements delivery. Never accept recipient addresses or secrets from an action.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import select

from perennial_authorization.errors import AuthorizationError
from perennial_authorization.persistence.models import DeliveryOutbox


class NotificationRoute(Protocol):
    async def deliver(self, delivery_id: str, owner_id: str, request_id: str, payload: dict) -> None:
        """Send an idempotent hint to this route's configured recipients only."""
        ...


async def enqueue_notification(
    service, administrator, *, route_id: str, request_id: str, registered_routes: dict[str, NotificationRoute]
) -> str:
    current = await service.principal(administrator.owner_id, administrator.principal_id)
    if "admin" not in administrator.scopes or "admin" not in current.scopes or current.disabled:
        raise AuthorizationError(
            "forbidden", "Notification routing requires current administrator scope.", status_code=403
        )
    if route_id not in registered_routes:
        raise AuthorizationError(
            "notification_unconfigured",
            "The exact notification route must be configured explicitly.",
            status_code=422,
        )
    detail = await service.detail(administrator, request_id)
    key = f"notify:{route_id}:{request_id}:{detail.receipt.revision}"
    async with service.database.transaction(administrator.owner_id) as session:
        previous = await session.scalar(
            select(DeliveryOutbox).where(
                DeliveryOutbox.owner_id == administrator.owner_id, DeliveryOutbox.logical_key == key
            )
        )
        if previous:
            return previous.id
        delivery_id = "notification:" + uuid4().hex
        session.add(
            DeliveryOutbox(
                id=delivery_id,
                owner_id=administrator.owner_id,
                request_id=request_id,
                logical_key=key,
                kind="notification.deliver",
                state="pending",
                attempts=0,
                lease_fence=0,
                available_at=datetime.now(UTC),
                payload={
                    "route_id": route_id,
                    "request_id": request_id,
                    "revision": detail.receipt.revision,
                    "action_sha256": detail.receipt.action_sha256,
                },
            )
        )
        return delivery_id
