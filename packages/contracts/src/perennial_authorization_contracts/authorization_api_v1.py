"""Additional executable proposed server models. No policy/storage is implemented."""
from __future__ import annotations

from typing import Literal, Protocol

from pydantic import AwareDatetime, Field, model_validator

from .interop_v1 import (
    ActionEnvelope, ApprovalDecision, ExecutionReceipt, Identifier, OperationContext,
    ProviderCapabilities, Sha256, StrictModel,
)


class ReviewCommand(StrictModel):
    action_sha256: Sha256 = Field(description="Digest displayed to reviewer; checked against immutable action.")
    expected_revision: int = Field(ge=1, description="Review CAS precondition.")
    decision: Literal["approved", "denied"] = Field(description="Human review choice; reviewer identity is transport-derived.")
    reason: str = Field(min_length=1, max_length=4000, description="Auditable reviewer explanation.")


class ClaimRequest(StrictModel):
    execution_id: Identifier = Field(description="Stable exact effect attempt identity.")
    action_sha256: Sha256 = Field(description="Exact approved canonical action digest.")
    expected_target_revision: str | None = Field(default=None, description="Destination CAS validated by actual host executor.")


class ActionReceipt(StrictModel):
    request_id: Identifier = Field(description="Original stable action identity.")
    action_sha256: Sha256 = Field(description="Digest of retained action bytes.")
    revision: int = Field(ge=1, description="CAS revision of request/decision view.")
    state: Literal["pending", "approved", "denied", "cancelled", "expired"] = Field(description="Review state; effect state is separate.")
    decision: ApprovalDecision | None = Field(default=None, description="Immutable terminal decision when available.")
    execution_state: Literal["not_started", "claimed", "succeeded", "failed", "uncertain", "blocked"] = Field(
        default="not_started", description="Independent effect lifecycle.")
    review_url: str | None = Field(default=None, description="Server-configured authenticated review location.")

    @model_validator(mode="after")
    def decision_consistent(self) -> ActionReceipt:
        if self.state == "pending":
            if self.decision is not None:
                raise ValueError("pending action cannot contain terminal decision")
        elif self.decision is None or self.decision.state != self.state:
            raise ValueError("terminal action requires matching decision")
        if self.decision is not None and (
            self.decision.request_id != self.request_id or self.decision.action_sha256 != self.action_sha256
        ):
            raise ValueError("decision binding mismatch")
        return self


class ClaimReceipt(StrictModel):
    request_id: Identifier = Field(description="Approved action.")
    execution_id: Identifier = Field(description="One authorized exact effect attempt.")
    action_sha256: Sha256 = Field(description="Approved exact action digest.")
    state: Literal["prepared", "claimed", "blocked", "uncertain"] = Field(description="Includes upstream consume/reconciliation status.")
    provider_consumption_id: str | None = Field(default=None, description="AAP consumption proof reference if provider selected.")


class DispatchStartReceipt(StrictModel):
    """Typed acknowledgement of the durable, exactly-once start intent.

    The fence is an operation identity bound to this execution attempt, not a
    bearer credential. The trusted host adapter must hand it to the actual effect
    boundary together with the approved action digest. A lost receipt is
    recovered by inspecting the existing attempt; it never authorizes a new one.
    """

    request_id: Identifier = Field(description="Approved action whose dispatch started.")
    execution_id: Identifier = Field(description="Exact effect attempt the fence belongs to.")
    action_sha256: Sha256 = Field(description="Exact approved action digest bound to the fence.")
    dispatch_fence: str = Field(
        min_length=1, description="Durable one-attempt start identity supplied to the host."
    )
    started_at: AwareDatetime = Field(description="UTC timestamp when the start intent became durable.")


class ActionPage(StrictModel):
    """One bounded slice of the authorized pending-review queue."""

    items: list[ActionReceipt] = Field(description="Authorized pending review receipts in oldest-first order.")
    next_cursor: str | None = Field(
        description="Opaque, owner/epoch/filter-bound continuation; null when the scan is exhausted."
    )
    scanned: int = Field(
        ge=0, description="Number of pending action rows inspected for this page within the scan budget."
    )


class ApprovalProvider(Protocol):
    """Review-lifecycle provider surface.

    This protocol intentionally covers submission, authorized reads, cancellation
    and decision discovery. It is **not sufficient** to execute an effect: a
    complete effect provider must also implement :class:`EffectExecutionProvider`,
    which carries the typed, exactly-once dispatch-start phase. Consumers must not
    treat an `ApprovalProvider`-only implementation as an executable provider.
    """

    async def capabilities(self) -> ProviderCapabilities: ...
    async def submit(self, context: OperationContext, action: ActionEnvelope) -> ActionReceipt: ...
    async def fetch(self, context: OperationContext, request_id: str) -> ActionReceipt: ...
    async def cancel(self, context: OperationContext, request_id: str) -> ActionReceipt: ...
    async def prepare_execution(
        self, context: OperationContext, request: ClaimRequest
    ) -> ClaimReceipt: ...
    async def report_execution(self, context: OperationContext, receipt: ExecutionReceipt) -> None: ...


class EffectExecutionProvider(Protocol):
    """Required surface for a provider that can safely execute a reviewed effect.

    Every method carries the resolved ``request_id`` explicitly so a provider can
    never infer the authorized action from ambient state. Implementations must:

    * return a ``ClaimReceipt`` bound to ``request_id``, the requested
      ``execution_id`` and the exact ``action_sha256``;
    * return a ``DispatchStartReceipt`` bound to the same three values with a
      non-empty fence, and treat a repeated start as recovery, never a new effect;
    * accept only an ``ExecutionReceipt`` bound to the same attempt and action.

    A response that does not satisfy these bindings must fail closed before any
    host effect is invoked. ``prepare_execution`` is the compatibility entry point
    for external providers that must consume an upstream approval; when present it
    must bind the same claim and is never a substitute for the start fence.
    """

    async def claim(
        self, context: OperationContext, request_id: str, request: ClaimRequest
    ) -> ClaimReceipt: ...

    async def prepare_execution(
        self, context: OperationContext, request: ClaimRequest
    ) -> ClaimReceipt: ...

    async def start_dispatch(
        self, context: OperationContext, request_id: str, request: ClaimRequest
    ) -> DispatchStartReceipt: ...

    async def report_execution(self, context: OperationContext, receipt: ExecutionReceipt) -> None: ...


class ReconciliationProvider(Protocol):
    """Separately privileged recovery surface; never the ordinary executor.

    Recovery requires distinct operator authority. It records an immutable host
    proof for an already-started attempt that cannot be re-executed. Implementations
    must be replay-safe: repeating the same proof and terminal receipt returns the
    retained outcome instead of failing a blind retry after a lost acknowledgement.
    """

    async def reconcile_execution(
        self, context: OperationContext, receipt: ExecutionReceipt, *, proof: dict
    ) -> ActionReceipt | None: ...


class ErrorResponse(StrictModel):
    code: str = Field(description="Stable machine-readable domain error code.")
    message: str = Field(description="Safe bounded explanation; no secrets or raw SQL.")
    operation_id: Identifier | None = Field(default=None, description="Correlation with durable operation where present.")
    retryable: bool = Field(description="Retry permitted under same idempotency key, never permission to repeat unknown effect.")
