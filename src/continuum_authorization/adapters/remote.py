"""Least-privilege HTTP adapters for out-of-process SDK effect workers.

The authorization service is the authority. This client is a thin transport
binding for a trusted host adapter: it never performs an effect, never chooses
a credential from model input, and never retries a mutating request. A retried
``POST /dispatch`` or ``POST /execution`` would be a new attempt, not a safe
replay; the durable claim/start ledger is what makes recovery idempotent.

Three independent transports are supported:

* ``requester`` submits the canonical action under the original actor's
  transport identity (``submit``/``read``/``cancel``).
* ``executor`` claims, starts and reports exactly one effect attempt
  (``execute``/``read``).
* ``recovery`` is a separately authorized operator transport used only for
  proof-backed reconciliation of an already started, uncertain attempt. It is
  never derived from the executor credential and never dispatches an effect.

Reusing one transport for another role fails closed on the server. The client
never widens scopes or lets a caller select another owner/route. The
``principal`` argument is only an owner-routing assertion; the server derives
the real principal from the bound bearer credential.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx
from continuum_authorization_contracts import (
    ActionEnvelope,
    ActionPage,
    ActionReceipt,
    ClaimReceipt,
    ClaimRequest,
    DispatchStartReceipt,
    ExecutionReceipt,
    StrictModel,
)
from pydantic import ValidationError

from continuum_authorization.errors import AuthorizationError, conflict
from continuum_authorization.identity import Principal


def _parse(model: type[StrictModel], payload: Any):
    """Validate a response body, surfacing contract drift as a typed 502 error."""
    try:
        return model.model_validate(payload)
    except ValidationError:
        raise AuthorizationError(
            "invalid_response",
            "The authorization response does not satisfy the frozen contract.",
            status_code=502,
            retryable=True,
        ) from None


def _bound_claim(receipt: ClaimReceipt, request_id: str, request: ClaimRequest) -> ClaimReceipt:
    if (
        receipt.request_id != request_id
        or receipt.execution_id != request.execution_id
        or receipt.action_sha256 != request.action_sha256
    ):
        raise conflict("claim_binding", "The claim receipt does not bind this exact action attempt.")
    return receipt


def _bound_start(
    receipt: DispatchStartReceipt, request_id: str, request: ClaimRequest
) -> DispatchStartReceipt:
    if (
        receipt.request_id != request_id
        or receipt.execution_id != request.execution_id
        or receipt.action_sha256 != request.action_sha256
        or not receipt.dispatch_fence.strip()
    ):
        raise conflict(
            "dispatch_binding", "The dispatch start receipt does not bind this exact action attempt."
        )
    return receipt


class RemoteAuthorizationClient:
    """OperationGuard-compatible facade over the authenticated HTTP API."""

    def __init__(
        self,
        *,
        owner_id: str,
        requester: httpx.AsyncClient,
        executor: httpx.AsyncClient,
        reader: httpx.AsyncClient | None = None,
        recovery: httpx.AsyncClient | None = None,
    ) -> None:
        if not owner_id:
            raise ValueError("A remote client must be bound to exactly one trusted owner.")
        self.owner_id = owner_id
        self.requester = requester
        self.executor = executor
        self.reader = reader or executor
        self.recovery = recovery

    def _owner(self, principal: Principal) -> None:
        if principal.owner_id != self.owner_id:
            raise PermissionError("A remote authorization client cannot route another owner.")
        if principal.disabled:
            raise PermissionError("The bound principal is disabled.")

    @staticmethod
    async def _json(response: httpx.Response, *, required: bool = True) -> Any:
        if not 200 <= response.status_code < 300:
            body: dict[str, Any] = {}
            try:
                parsed = response.json()
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                body = parsed
            # Non-object error bodies (array/string/null) are never reflected.
            raise AuthorizationError(
                str(body.get("code") or "request_failed"),
                str(body.get("message") or "The authorization request was rejected."),
                status_code=response.status_code if response.status_code >= 400 else 502,
                retryable=bool(body.get("retryable", False)),
                operation_id=body.get("operation_id"),
            )
        if not response.content:
            if required:
                raise AuthorizationError(
                    "invalid_response",
                    "The authorization response was empty where a contract object was required.",
                    status_code=502,
                    retryable=True,
                )
            return None
        try:
            return response.json()
        except ValueError:
            raise AuthorizationError(
                "invalid_response",
                "The authorization response was not valid JSON.",
                status_code=502,
                retryable=True,
            ) from None

    @staticmethod
    def _path(request_id: str, suffix: str = "") -> str:
        return f"/v1/actions/{quote(request_id, safe='')}{suffix}"

    async def submit(
        self,
        principal: Principal,
        action: ActionEnvelope,
        idempotency_key: str,
        *,
        provider_id: str | None = None,
        sdk_link: dict | None = None,
    ) -> ActionReceipt:
        """Submit the exact canonical action through the original requester."""
        self._owner(principal)
        if provider_id is not None or sdk_link is not None:
            raise ValueError(
                "Provider selection and SDK links are trusted server-side configuration, not remote input."
            )
        response = await self.requester.post(
            "/v1/actions",
            json=action.model_dump(mode="json"),
            headers={"Idempotency-Key": idempotency_key},
        )
        return _parse(ActionReceipt, await self._json(response))

    async def get(self, principal: Principal, request_id: str) -> ActionReceipt:
        self._owner(principal)
        response = await self.reader.get(self._path(request_id))
        return _parse(ActionReceipt, await self._json(response))

    async def detail(self, principal: Principal, request_id: str):
        from continuum_authorization.reviews.models import ActionDetail

        self._owner(principal)
        response = await self.reader.get(self._path(request_id, "/detail"))
        return _parse(ActionDetail, await self._json(response))

    async def pending(
        self,
        principal: Principal,
        *,
        limit: int = 100,
        after: str | None = None,
        scan_budget: int | None = None,
    ) -> ActionPage:
        self._owner(principal)
        params: dict[str, object] = {"limit": limit}
        if after is not None:
            params["after"] = after
        if scan_budget is not None:
            params["scan_budget"] = scan_budget
        response = await self.reader.get("/v1/reviews", params=params)
        return _parse(ActionPage, await self._json(response))

    async def claim(
        self, principal: Principal, request_id: str, request: ClaimRequest
    ) -> ClaimReceipt:
        self._owner(principal)
        response = await self.executor.post(
            self._path(request_id, "/claim"), json=request.model_dump(mode="json")
        )
        receipt = _parse(ClaimReceipt, await self._json(response))
        return _bound_claim(receipt, request_id, request)

    async def check_dispatch(
        self, principal: Principal, request_id: str, request: ClaimRequest
    ) -> None:
        """Local preflight only; the server repeats every check inside /dispatch.

        This cannot report an already-started fence because the fence is not part
        of the read receipt. A started attempt is discovered from the typed
        ``dispatch_already_started`` error returned by :meth:`mark_dispatch_started`.
        """
        self._owner(principal)
        detail = await self.detail(principal, request_id)
        if detail.receipt.execution_state in {"succeeded", "failed", "uncertain"}:
            raise conflict("execution_terminal", "This attempt already has a definitive or uncertain outcome.")
        if detail.receipt.state != "approved":
            raise conflict("not_approved", "This action has no approved decision.")
        if detail.receipt.action_sha256 != request.action_sha256:
            raise conflict("action_digest_mismatch", "The dispatch digest differs from the approved action.")

    async def mark_dispatch_started(
        self, principal: Principal, request_id: str, request: ClaimRequest
    ) -> DispatchStartReceipt:
        """Obtain the durable start fence from the server exactly once."""
        self._owner(principal)
        response = await self.executor.post(
            self._path(request_id, "/dispatch"), json=request.model_dump(mode="json")
        )
        receipt = _parse(DispatchStartReceipt, await self._json(response))
        return _bound_start(receipt, request_id, request)

    async def report_execution(
        self, principal: Principal, request_id: str, receipt: ExecutionReceipt
    ) -> ActionReceipt:
        self._owner(principal)
        response = await self.executor.post(
            self._path(request_id, "/execution"), json=receipt.model_dump(mode="json")
        )
        return _parse(ActionReceipt, await self._json(response))

    async def reconcile_execution(
        self,
        principal: Principal,
        request_id: str,
        receipt: ExecutionReceipt,
        *,
        proof: dict,
    ) -> ActionReceipt:
        """Record immutable host proof for a started, uncertain attempt.

        Recovery uses its own operator transport. The call is safe to repeat with
        the identical receipt and proof: the server returns the retained outcome
        instead of failing after a lost acknowledgement. A different outcome or
        proof for an already reconciled attempt is a conflict, never a new effect.
        """
        self._owner(principal)
        if self.recovery is None:
            raise PermissionError(
                "Proof-backed reconciliation requires a separate recovery transport."
            )
        if receipt.state not in {"succeeded", "failed"}:
            raise AuthorizationError(
                "invalid_reconciliation",
                "Reconciliation requires a terminal effect outcome.",
                status_code=422,
            )
        response = await self.recovery.post(
            f"/v1/admin/actions/{quote(request_id, safe='')}/reconcile",
            json={"receipt": receipt.model_dump(mode="json"), "proof": proof},
        )
        recorded = _parse(ActionReceipt, await self._json(response))
        if recorded.request_id != request_id or recorded.action_sha256 != receipt.action_sha256:
            raise conflict("reconciliation_binding", "Reconciliation does not bind the original attempt.")
        return recorded
