"""One protected operation boundary for REST, CLI, agent and scheduler callers.

Harness is a host contract, not a second dispatcher. A host must check its own
current credentials and perform the target compare-and-set atomically with the
effect. This module supplies the preceding durable authorization claim and
one-attempt start fence. A lost acknowledgement is never retried as a new effect.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from continuum_authorization_contracts import (
    ActionEnvelope,
    ArtifactRef,
    ClaimRequest,
    ExecutionReceipt,
    content_digest,
)

from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal


class EffectUncertain(RuntimeError):
    """A previously started effect requires authenticated host reconciliation."""


class PreEffectRejected(PermissionError):
    """The host guarantees no side effect was started for this attempt."""


@dataclass(frozen=True, slots=True)
class HostEffectResult:
    """Definitive, retained result returned by a host's fenced operation core."""

    state: Literal["succeeded", "failed"]
    result: ArtifactRef | None = None
    value: Any = None


@dataclass(frozen=True, slots=True)
class HostObservation:
    """Read-only evidence about an existing attempt; it never launches work."""

    state: Literal["not_started", "succeeded", "failed", "uncertain"]
    proof: str
    result: ArtifactRef | None = None


class FencedEffectExecutor(Protocol):
    async def execute(
        self,
        action: ActionEnvelope,
        *,
        principal: Principal,
        execution_id: str,
        dispatch_token: str,
    ) -> HostEffectResult:
        """Check current access and target CAS at the actual effect boundary.

        Bind the execution ID and dispatch token to the full action digest.
        Return an existing receipt or refuse if this attempt is already known;
        never repeat a remote effect merely because the caller retried.
        """
        ...

    async def inspect(self, action: ActionEnvelope, *, execution_id: str) -> HostObservation:
        """Look up authenticated operation evidence, without executing anything."""
        ...


ProviderPreparation = Callable[[Principal, Any, ClaimRequest], Awaitable[str]]


class OperationGuard:
    """Shared entry point for every protected host effect.

    ``service`` is an AuthorizationService. Keeping this adapter structural lets
    a host supply an authenticated HTTP client with the same narrow interface.
    Provider preparation is an optional trusted AAP bridge, never a fallback.
    """

    def __init__(
        self,
        service: Any,
        executor: FencedEffectExecutor,
        *,
        prepare_provider: ProviderPreparation | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.service = service
        self.executor = executor
        self.prepare_provider = prepare_provider
        self.clock = clock

    async def execute(
        self,
        principal: Principal,
        request_id: str,
        request: ClaimRequest,
    ) -> HostEffectResult:
        detail = await self.service.detail(principal, request_id)
        if detail.receipt.execution_state in {"succeeded", "failed", "uncertain"}:
            raise EffectUncertain(
                "This attempt has an outcome or requires reconciliation; it cannot be restarted."
            )
        action = ActionEnvelope.model_validate_json(detail.action.model_dump_json())
        if request.action_sha256 != content_digest(action):
            raise PreEffectRejected("The requested effect does not match the reviewed action.")
        claim = await self.service.claim(principal, request_id, request)
        if (
            claim.request_id != request_id
            or claim.execution_id != request.execution_id
            or claim.action_sha256 != request.action_sha256
        ):
            raise PreEffectRejected("The claim receipt does not bind this exact reviewed attempt.")
        if claim.state == "claimed":
            try:
                await self.service.check_dispatch(principal, request_id, request)
            except Exception as exc:
                if getattr(exc, "code", None) == "dispatch_already_started":
                    raise EffectUncertain(
                        "This attempt already started; reconcile its host receipt."
                    ) from exc
                raise
        if detail.provider_id != "local":
            if self.prepare_provider is None:
                raise PreEffectRejected("The selected provider has not authorized execution start.")
            consumption_id = await self.prepare_provider(principal, detail, request)
            await self.service.confirm_provider_consumption(
                principal.owner_id, request_id, request.execution_id, consumption_id
            )
        await self.service.check_dispatch(principal, request_id, request)
        try:
            started = await self.service.mark_dispatch_started(principal, request_id, request)
        except Exception as exc:
            if getattr(exc, "code", None) == "dispatch_already_started":
                raise EffectUncertain("This attempt already started; reconcile its host receipt.") from exc
            definitive = isinstance(exc, AuthorizationError) and exc.status_code < 500
            if definitive and getattr(exc, "code", None) not in {"invalid_response", "request_failed"}:
                raise
            # The request may have committed before its acknowledgement was lost.
            # The outcome is unknown, so never imply that no effect started.
            raise EffectUncertain(
                "The dispatch start acknowledgement was lost; inspect the existing attempt."
            ) from exc
        if (
            started.request_id != request_id
            or started.execution_id != request.execution_id
            or started.action_sha256 != request.action_sha256
            or not started.dispatch_fence.strip()
        ):
            # The server may already have committed the start intent. The outcome
            # is unknown here, so treat it exactly like a lost acknowledgement.
            await self._record_uncertain(principal, request_id, request)
            raise EffectUncertain(
                "The dispatch start receipt does not bind this attempt; inspect the host outcome."
            )
        try:
            result = await self.executor.execute(
                action,
                principal=principal,
                execution_id=request.execution_id,
                dispatch_token=started.dispatch_fence,
            )
            if not isinstance(result, HostEffectResult):
                raise TypeError("The host must return a definitive HostEffectResult.")
        except PreEffectRejected:
            # The start intent is already durable, but this host return is proof
            # of a definitive refused attempt. It cannot be re-opened for retry.
            await self._record(principal, request_id, request, "failed")
            raise
        except BaseException as exc:
            # Even cancellation can happen after a remote effect accepted work.
            # A failed local report leaves the durable started intent for recovery.
            await self._record_uncertain(principal, request_id, request)
            if isinstance(exc, asyncio.CancelledError):
                raise
            if not isinstance(exc, Exception):
                raise
            raise EffectUncertain(
                "The effect outcome is unknown; inspect the existing host attempt."
            ) from exc
        try:
            await self._record(principal, request_id, request, result.state, result.result)
        except Exception as exc:
            await self._record_uncertain(principal, request_id, request)
            raise EffectUncertain(
                "The host result exists but its local acknowledgement is unresolved."
            ) from exc
        return result

    async def inspect(self, principal: Principal, request_id: str, execution_id: str) -> HostObservation:
        """Read evidence for an operator; this deliberately does not retry execution."""
        detail = await self.service.detail(principal, request_id)
        return await self.executor.inspect(detail.action, execution_id=execution_id)

    async def _record(
        self,
        principal: Principal,
        request_id: str,
        request: ClaimRequest,
        state: Literal["succeeded", "failed", "uncertain", "blocked"],
        result: ArtifactRef | None = None,
    ) -> None:
        await self.service.report_execution(
            principal,
            request_id,
            ExecutionReceipt(
                execution_id=request.execution_id,
                request_id=request_id,
                action_sha256=request.action_sha256,
                state=state,
                recorded_at=self.clock(),
                result=result,
            ),
        )

    async def _record_uncertain(self, principal: Principal, request_id: str, request: ClaimRequest) -> None:
        try:
            async with asyncio.timeout(5):
                await self._record(principal, request_id, request, "uncertain")
        except Exception:
            # Started intents survive this failure and cannot be dispatched again.
            # Never replace the original failure with a successful-looking result.
            return


class FakeHarnessExecutor:
    """Explicit test fixture with atomic target CAS and counted, fenced effects.

    This is intentionally not a production Harness implementation. Its receipt
    journal is in memory; authorization storage and the real host's durable
    operation journal remain independent authorities.
    """

    def __init__(self, *, test_mode: bool) -> None:
        if test_mode is not True:
            raise ValueError("FakeHarnessExecutor is available only in explicit test mode.")
        self.targets: dict[tuple[str, str, str], str | None] = {}
        self.revoked: set[tuple[str, str]] = set()
        self.records: dict[tuple[str, str], dict[str, Any]] = {}
        self.effect_count = 0
        self.failure: Literal["before", "after"] | None = None
        self._lock = asyncio.Lock()

    async def execute(
        self,
        action: ActionEnvelope,
        *,
        principal: Principal,
        execution_id: str,
        dispatch_token: str,
    ) -> HostEffectResult:
        async with self._lock:
            key = (action.actor.owner_id, execution_id)
            digest = content_digest(action)
            previous = self.records.get(key)
            if previous is not None:
                if previous["digest"] != digest or previous["dispatch_token"] != dispatch_token:
                    raise PreEffectRejected("An execution identity was reused for a different action.")
                return previous["result"]
            if principal.owner_id != action.actor.owner_id:
                raise PreEffectRejected("Cross-owner effect refused.")
            if (principal.owner_id, principal.principal_id) in self.revoked:
                raise PreEffectRejected("The host's current execution permission is revoked.")
            target_key = (action.actor.owner_id, action.target_environment, action.target_id)
            if target_key not in self.targets:
                raise PreEffectRejected("The destination is not registered with this test host.")
            if self.targets[target_key] != action.expected_target_revision:
                raise PreEffectRejected("The destination revision changed.")
            if self.failure == "before":
                self.failure = None
                raise ConnectionError("Synthetic crash before host effect.")
            self.effect_count += 1
            result = HostEffectResult("succeeded", value={"effect_number": self.effect_count})
            self.records[key] = {
                "digest": digest,
                "dispatch_token": dispatch_token,
                "result": result,
            }
            self.targets[target_key] = action.candidate_sha256 or f"effect:{self.effect_count}"
            if self.failure == "after":
                self.failure = None
                raise ConnectionError("Synthetic lost acknowledgement after host effect.")
            return result

    async def inspect(self, action: ActionEnvelope, *, execution_id: str) -> HostObservation:
        async with self._lock:
            record = self.records.get((action.actor.owner_id, execution_id))
            if record is None:
                return HostObservation("not_started", "test-host:operation-absent")
            if record["digest"] != content_digest(action):
                return HostObservation("uncertain", "test-host:binding-conflict")
            return HostObservation(record["result"].state, "test-host:retained-receipt-fixture")
