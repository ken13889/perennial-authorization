"""Selected local provider: durable service operations, no second review queue."""

from __future__ import annotations

from typing import TYPE_CHECKING

from continuum_authorization_contracts import (
    ActionEnvelope,
    ActionReceipt,
    ClaimReceipt,
    ClaimRequest,
    ExecutionReceipt,
    OperationContext,
    ProviderCapabilities,
)

from .errors import ProviderError

if TYPE_CHECKING:
    from continuum_authorization.service import AuthorizationService


class LocalProvider:
    def __init__(self, service: AuthorizationService) -> None:
        self.service = service

    async def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            supports_nonexpiring_review=True,
            supports_polling=True,
            supports_authenticated_notifications=False,
        )

    async def _principal(self, context: OperationContext):
        principal = await self.service.principal(context.actor.owner_id, context.actor.principal_id)
        if principal.actor != context.actor:
            raise ProviderError(
                "provider_actor_mismatch",
                "Operation identity differs from the current trusted principal",
                status=403,
            )
        return principal

    async def submit(self, context: OperationContext, action: ActionEnvelope) -> ActionReceipt:
        principal = await self._principal(context)
        if context.cancellation_requested:
            raise ProviderError(
                "operation_cancelled", "Operation was cancelled before submission", status=409
            )
        return await self.service.submit(principal, action, context.idempotency_key, provider_id="local")

    async def fetch(self, context: OperationContext, request_id: str) -> ActionReceipt:
        return await self.service.get(await self._principal(context), request_id)

    async def cancel(self, context: OperationContext, request_id: str) -> ActionReceipt:
        principal = await self._principal(context)
        current = await self.service.get(principal, request_id)
        return await self.service.cancel(principal, request_id, expected_revision=current.revision)

    async def prepare_execution(self, context: OperationContext, request: ClaimRequest) -> ClaimReceipt:
        if context.cancellation_requested:
            raise ProviderError("operation_cancelled", "Operation was cancelled before claim", status=409)
        return await self.service.claim(await self._principal(context), context.operation_id, request)

    async def report_execution(self, context: OperationContext, receipt: ExecutionReceipt) -> None:
        await self.service.report_execution(await self._principal(context), receipt.request_id, receipt)
