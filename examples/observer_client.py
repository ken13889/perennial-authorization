"""Contract-only observer client. No authorization server or observer internals imported."""

from __future__ import annotations

from urllib.parse import quote

import httpx
from continuum_authorization_contracts import (
    ActionEnvelope,
    ActionReceipt,
    ApprovalDecision,
    content_digest,
    verify_decision_binding,
)


class ObserverClient:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def propose(self, action: ActionEnvelope, *, idempotency_key: str) -> ActionReceipt:
        response = await self.client.post(
            "/v1/actions", json=action.model_dump(mode="json"), headers={"Idempotency-Key": idempotency_key}
        )
        response.raise_for_status()
        receipt = ActionReceipt.model_validate(response.json())
        if receipt.request_id != action.request_id or receipt.action_sha256 != content_digest(action):
            raise ValueError("Authorization receipt does not bind the frozen candidate proposal")
        return receipt

    async def receipt(self, request_id: str) -> ActionReceipt:
        response = await self.client.get(f"/v1/actions/{quote(request_id, safe='')}")
        response.raise_for_status()
        return ActionReceipt.model_validate(response.json())

    async def decisions(self, *, after: str | None = None) -> tuple[list[ApprovalDecision], str | None]:
        response = await self.client.get("/v1/decisions", params={"after": after} if after else {})
        response.raise_for_status()
        body = response.json()
        return [ApprovalDecision.model_validate(value) for value in body["decisions"]], body["next_cursor"]

    @staticmethod
    def verify_approved(action: ActionEnvelope, decision: ApprovalDecision) -> None:
        # This is integrity only. A privileged host's OperationGuard still performs
        # current access, target, evidence, provider and execution claim checks.
        verify_decision_binding(action, decision)
