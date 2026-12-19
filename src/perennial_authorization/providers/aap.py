"""Durable finite-window AAP adapter with exact bindings and consume ownership."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from perennial_authorization_contracts import (
    ActionEnvelope,
    ActionReceipt,
    ApprovalDecision,
    ClaimReceipt,
    ClaimRequest,
    ExecutionReceipt,
    OperationContext,
    ProviderCapabilities,
    content_digest,
)

from .errors import ProviderConflict, ProviderError, UnsupportedCapability
from .http import AAPClient
from .journal import ProviderJournal, ProviderRecord
from .models import ApprovalRequest, CreateApprovalRequest, OutcomeReport


@dataclass(frozen=True)
class AAPBinding:
    """Trusted owner/instance routing, supplied from administrator configuration."""

    owner_id: str
    provider_id: str
    instance_id: UUID


def _key(*parts: str) -> str:
    # Length-prefixing prevents ambiguity between identifiers containing separators.
    encoded = b"".join(len(part.encode()).to_bytes(4, "big") + part.encode() for part in parts)
    return hashlib.sha256(encoded).hexdigest()


class AAPProvider:
    def __init__(
        self,
        binding: AAPBinding,
        client: AAPClient,
        journal: ProviderJournal,
        *,
        clock: Callable[[], datetime] | None = None,
        confirm_consumption: Callable[[str, str, str, str], Awaitable[None]] | None = None,
    ) -> None:
        self.binding = binding
        self.client = client
        self.journal = journal
        self.clock = clock or (lambda: datetime.now(UTC))
        self.confirm_consumption = confirm_consumption

    async def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            supports_nonexpiring_review=False,
            supports_polling=True,
            supports_authenticated_notifications=True,
        )

    def _context(self, context: OperationContext, *, starting: bool = False) -> None:
        if context.actor.owner_id != self.binding.owner_id:
            raise ProviderError(
                "provider_owner_mismatch", "Provider instance belongs to a different owner", status=403
            )
        if starting and context.cancellation_requested:
            raise ProviderError(
                "operation_cancelled", "The operation was cancelled before provider dispatch", status=409
            )

    async def _load(self, context: OperationContext, request_id: str) -> ProviderRecord:
        self._context(context)
        row = await self.journal.get(self.binding.owner_id, request_id)
        if row is None:
            raise ProviderError(
                "provider_request_missing", "No provider mapping exists for this action", status=404
            )
        if row.provider_id != self.binding.provider_id or row.instance_id != str(self.binding.instance_id):
            raise ProviderConflict("Provider routing changed for a retained approval")
        return row

    def _body(self, action: ActionEnvelope) -> CreateApprovalRequest:
        if action.review_deadline is None:
            raise UnsupportedCapability()
        seconds = int((action.review_deadline - self.clock()).total_seconds())
        if seconds < 1:
            raise ProviderError("review_deadline_elapsed", "Finite review deadline has elapsed", status=409)
        # The exact full proposal is visible in AAP arguments: the destination,
        # candidate/evidence and policy cannot be hidden in an advisory context.
        return CreateApprovalRequest(
            tool=action.action_kind,
            arguments=action.model_dump(mode="json"),
            timeout=f"{seconds}s",
            context={
                "local_request_id": action.request_id,
                "owner_id": action.actor.owner_id,
                "action_sha256": content_digest(action),
                "canonicalization": "python-json-v1",
            },
        )

    def _receipt(self, row: ProviderRecord) -> ActionReceipt:
        if not row.last_response:
            return ActionReceipt(
                request_id=row.request_id, action_sha256=row.action_sha256, revision=1, state="pending"
            )
        request = ApprovalRequest.model_validate(row.last_response)
        decision = None
        if request.decision:
            action = row.action
            source = request.decision
            if (
                source.status == "approved"
                and action.review_deadline is not None
                and source.decided_at >= action.review_deadline
            ):
                raise ProviderConflict("AAP approval was decided after the immutable local review deadline")
            decision = ApprovalDecision(
                decision_id=f"aap-decision:{_key(str(self.binding.instance_id), str(request.id))}",
                request_id=row.request_id,
                action_sha256=row.action_sha256,
                state=source.status,
                decided_by=f"aap:{_key(self.binding.provider_id, str(self.binding.instance_id))}",
                decided_at=source.decided_at,
                execution_not_after=source.expires_at,
                reason=(source.note or f"{source.status} by the configured AAP provider")[:4000],
                provider_reference=f"aap:{self.binding.instance_id}:{request.id}",
            )
        return ActionReceipt(
            request_id=row.request_id,
            action_sha256=row.action_sha256,
            revision=1 if decision is None else 2,
            state=request.status,
            decision=decision,
        )

    async def submit(self, context: OperationContext, action: ActionEnvelope) -> ActionReceipt:
        # The frozen public model is shallow; detach nested proposed arguments
        # before the first await and every hashing/persistence boundary.
        action = ActionEnvelope.model_validate_json(action.model_dump_json())
        self._context(context, starting=True)
        if action.review_deadline is None:
            raise UnsupportedCapability()
        if action.actor.owner_id != self.binding.owner_id or action.actor != context.actor:
            raise ProviderError(
                "provider_actor_mismatch",
                "Submitted action differs from the trusted operation identity",
                status=403,
            )
        existing = await self.journal.get(self.binding.owner_id, action.request_id)
        if existing:
            row = await self._load(context, action.request_id)
            if row.action_sha256 != content_digest(action):
                raise ProviderConflict("The local request ID was reused with different action bytes")
        else:
            row = await self.journal.prepare(
                self.binding.owner_id,
                action,
                provider_id=self.binding.provider_id,
                instance_id=str(self.binding.instance_id),
                key=_key(
                    "aap-create",
                    self.binding.owner_id,
                    self.binding.provider_id,
                    str(self.binding.instance_id),
                    action.request_id,
                    content_digest(action),
                ),
                body=self._body(action),
            )
        if row.upstream_request_id:
            return await self.fetch(context, action.request_id)
        if self.clock() >= action.review_deadline:
            # A create replay could create a new late review when the original HTTP
            # request never reached the provider. Do not silently renew that window.
            raise ProviderError(
                "review_deadline_elapsed",
                "Unacknowledged submission requires reconciliation after its review deadline",
                status=409,
            )
        result = await self.client.create(
            CreateApprovalRequest.model_validate(row.request_body), row.idempotency_key
        )
        row = await self.journal.save_response(self.binding.owner_id, action.request_id, result)
        return self._receipt(row)

    async def fetch(self, context: OperationContext, request_id: str) -> ActionReceipt:
        row = await self._load(context, request_id)
        if row.upstream_request_id is None:
            raise ProviderError(
                "provider_submission_pending",
                "Request submission has not been acknowledged",
                status=409,
                retryable=True,
            )
        result = await self.client.fetch(row.upstream_request_id)
        row = await self.journal.save_response(self.binding.owner_id, request_id, result)
        return self._receipt(row)

    async def cancel(self, context: OperationContext, request_id: str) -> ActionReceipt:
        row = await self._load(context, request_id)
        if row.upstream_request_id is None:
            raise ProviderError(
                "provider_submission_pending",
                "Reconcile the pending provider submission before cancellation",
                status=409,
                retryable=True,
            )
        try:
            result = await self.client.cancel(row.upstream_request_id)
        except ProviderError as exc:
            if exc.status == 409 and exc.code == "already_terminal":
                return await self.fetch(context, request_id)
            raise
        row = await self.journal.save_response(self.binding.owner_id, request_id, result)
        return self._receipt(row)

    def _start_window(self, row: ProviderRecord) -> ApprovalRequest:
        if row.last_response is None:
            raise ProviderError(
                "provider_not_approved", "Provider request has no authoritative decision", status=409
            )
        request = ApprovalRequest.model_validate(row.last_response)
        local = self._receipt(row)
        if local.state != "approved" or request.decision is None:
            raise ProviderError("provider_not_approved", "Provider request is not approved", status=409)
        if request.decision.expires_at is None or self.clock() >= request.decision.expires_at:
            raise ProviderError(
                "execution_approval_expired", "The approved execution-start deadline has elapsed", status=409
            )
        if request.consumption and not row.consume_key:
            raise ProviderConflict(
                "The approval was consumed without this adapter's durable execution intent"
            )
        return request

    async def prepare_execution(self, context: OperationContext, request: ClaimRequest) -> ClaimReceipt:
        """``context.operation_id`` is the local action request ID for this method.

        The host must have reserved the core action claim first. This method only
        consumes AAP permission; the core dispatch fence still owns the effect.
        """
        self._context(context, starting=True)
        request_id = context.operation_id
        row = await self._load(context, request_id)
        if (
            row.action_sha256 != request.action_sha256
            or row.action.expected_target_revision != request.expected_target_revision
        ):
            raise ProviderConflict("Claim does not match the immutable reviewed action")
        await self.fetch(context, request_id)
        row = await self._load(context, request_id)
        self._start_window(row)
        consume_key = _key(
            "aap-consume",
            self.binding.owner_id,
            self.binding.provider_id,
            str(self.binding.instance_id),
            request_id,
            request.execution_id,
        )
        row = await self.journal.begin_consumption(
            self.binding.owner_id, request_id, request.execution_id, consume_key
        )
        try:
            result = await self.client.consume(row.upstream_request_id, row.consume_key)
            row = await self.journal.save_consumption(
                self.binding.owner_id, request_id, request.execution_id, result
            )
        except ProviderError as exc:
            if exc.retryable:
                await self.journal.mark_consume_uncertain(
                    self.binding.owner_id, request_id, request.execution_id
                )
            raise
        # A successful idempotent consume replay is allowed upstream after expiry.
        # It is proof for reconciliation, never permission to start late.
        self._start_window(row)
        reference = f"aap:{self.binding.instance_id}:{row.upstream_request_id}:{_key(row.consume_key)}"
        if self.confirm_consumption:
            await self.confirm_consumption(self.binding.owner_id, request_id, request.execution_id, reference)
        return ClaimReceipt(
            request_id=request_id,
            execution_id=request.execution_id,
            action_sha256=row.action_sha256,
            state="claimed",
            provider_consumption_id=reference,
        )

    async def reconcile_consumption(
        self, context: OperationContext, request_id: str, execution_id: str
    ) -> ProviderRecord:
        """Recover consumption proof under the SAME key; does not authorize dispatch."""
        row = await self._load(context, request_id)
        if row.execution_id != execution_id or not row.consume_key or not row.upstream_request_id:
            raise ProviderConflict("No retained consume intent exists for this exact execution")
        result = await self.client.consume(row.upstream_request_id, row.consume_key)
        return await self.journal.save_consumption(self.binding.owner_id, request_id, execution_id, result)

    async def assert_start_allowed(
        self, context: OperationContext, request_id: str, execution_id: str
    ) -> None:
        """Final bounded check immediately before the guarded host invocation."""
        self._context(context, starting=True)
        # Even a retained owned consume cannot bypass a now-revoked instance
        # credential. An unavailable authoritative fetch blocks every new start.
        await self.fetch(context, request_id)
        row = await self._load(context, request_id)
        if row.execution_id != execution_id or row.state != "consumed" or not row.consumption:
            raise ProviderConflict("This execution does not own confirmed AAP consumption")
        self._start_window(row)

    async def report_execution(self, context: OperationContext, receipt: ExecutionReceipt) -> None:
        row = await self._load(context, receipt.request_id)
        if row.action_sha256 != receipt.action_sha256 or row.execution_id != receipt.execution_id:
            raise ProviderConflict("Execution report does not bind this provider attempt")
        if receipt.state not in {"succeeded", "failed"}:
            # AAP has no uncertain/blocked outcome; retain those in our own journal.
            return
        if row.state != "consumed" or not row.consumption or not row.upstream_request_id:
            raise ProviderConflict("Cannot report an outcome without owned consumption proof")
        result = await self.client.outcome(row.upstream_request_id, OutcomeReport(status=receipt.state))
        await self.journal.save_response(self.binding.owner_id, receipt.request_id, result)
