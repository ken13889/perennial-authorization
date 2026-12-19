"""Leased, replay-safe SDK resolution using public owner scopes only."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import asdict, is_dataclass
from typing import Any

from perennial_agent import AuthorizationConflict, UnknownAuthorization, UnknownConversation
from perennial_authorization_contracts import ApprovalDecision


class SDKRoutingError(RuntimeError):
    """The original immutable SDK environment/profile has no registered route."""


class SDKRouter:
    """Trusted deployment registry, keyed by environment, partition and profile.

    A restored SDK database requires a new environment ID. Credentials may rotate,
    but an existing approval cannot be assigned to another environment or profile.
    Only this host component can obtain a SystemScope for scheduler inspection.
    All per-conversation decisions are resolved under the exact owner scope.
    """

    def __init__(self) -> None:
        self._routes: dict[tuple[str, str, str], Any] = {}

    def register(self, environment_id: str, sdk: Any) -> None:
        if not sdk.partition:
            raise ValueError("Authorization workers require an explicitly named SDK partition.")
        key = (environment_id, sdk.partition, sdk.profile_revision)
        if key in self._routes and self._routes[key] is not sdk:
            raise SDKRoutingError(
                "This immutable route already has a worker; unregister it explicitly first."
            )
        self._routes[key] = sdk

    def unregister(self, environment_id: str, partition: str, profile_revision: str) -> None:
        self._routes.pop((environment_id, partition, profile_revision), None)

    def worker(self, link: dict[str, Any]) -> Any:
        key = (link["environment_id"], link["partition"], link["profile_revision"])
        sdk = self._routes.get(key)
        if sdk is None:
            raise SDKRoutingError("The original SDK environment and profile are unavailable.")
        if (sdk.partition, sdk.profile_revision) != key[1:]:
            raise SDKRoutingError("A registered SDK worker changed its immutable binding.")
        return sdk

    async def scope(self, link: dict[str, Any]) -> Any:
        return self.worker(link).as_owner(link["owner_id"])

    async def resume_runnable(self, link: dict[str, Any]) -> bool:
        """A bounded scheduler pickup; periodic list_runnable remains authoritative.

        Resolution does not execute work itself. Hosts can instead pass a queue
        wakeup function to ResolutionWorker and run this in their scheduler.
        """
        sdk = self.worker(link)
        if sdk.operator_only:
            raise SDKRoutingError("An operator-only SDK cannot run a resumed turn.")
        page = await sdk.as_system().list_runnable(limit=500)
        if any(
            row.conversation_id == link["conversation_id"]
            and row.run_id == link["run_id"]
            and row.partition == link["partition"]
            for row in page
        ):
            await sdk.as_owner(link["owner_id"]).resume(link["conversation_id"])
            return True
        return False


ScopeResolver = Callable[[dict[str, Any]], Awaitable[Any]]
Wakeup = Callable[[dict[str, Any]], Awaitable[Any]]


class ResolutionWorker:
    """Replay resolution intents until the SDK commits the matching deferral.

    Technical RPC timeouts and leases are bounded; human waiting is not. The
    worker never reads SDK tables. UnknownAuthorization is retriable while the
    same run can still defer; terminal, replaced or missing runs become visible
    orphan/late states rather than authorizing unrelated new work.
    """

    def __init__(
        self,
        service: Any,
        scope_resolver: ScopeResolver,
        *,
        worker_id: str,
        wakeup: Wakeup | None = None,
        rpc_timeout_seconds: float = 10.0,
        retry_seconds: float = 5.0,
    ) -> None:
        if not 0 < rpc_timeout_seconds <= 60:
            raise ValueError("Resolution RPC timeout must be positive and at most 60 seconds.")
        if not 0 < retry_seconds <= 300:
            raise ValueError("Resolution retry delay must be positive and at most 300 seconds.")
        self.service = service
        self.scope_resolver = scope_resolver
        self.worker_id = worker_id
        self.wakeup = wakeup
        self.rpc_timeout_seconds = rpc_timeout_seconds
        self.retry_seconds = retry_seconds

    async def run_once(self, *, limit: int = 100) -> dict[str, int]:
        counts: dict[str, int] = {}
        # Claim one item at a time. A whole leased batch could outlive its lease
        # while waiting behind earlier RPCs and then lose its write fences.
        for _ in range(limit):
            items = await self.service.lease_resolution_intents(
                self.worker_id,
                limit=1,
                lease_seconds=max(30, int(self.rpc_timeout_seconds * 3 + 5)),
            )
            if not items:
                break
            item = items[0]
            state = await self._resolve(item)
            counts[state] = counts.get(state, 0) + 1
        return counts

    async def _finish(self, item: dict[str, Any], state: str, *, receipt=None, reason=None) -> str:
        await self.service.finish_resolution_intent(
            item["id"],
            item["lease_fence"],
            state=state,
            receipt=receipt,
            reason=reason,
            retry_after_seconds=min(300, self.retry_seconds * 2 ** min(item.get("attempts", 1) - 1, 6)),
        )
        return state

    async def _resolve(self, item: dict[str, Any]) -> str:
        link = item["link"]
        try:
            decision = ApprovalDecision.model_validate(item["decision"])
            if (
                decision.request_id != link["request_id"]
                or decision.action_sha256 != link["action_sha256"]
                or item["owner_id"] != link["owner_id"]
            ):
                return await self._finish(item, "conflict", reason="decision_binding_mismatch")
            if link.get("state") == "direct":
                return await self._finish(item, "applied", receipt={"direct_hook": True})
            async with asyncio.timeout(self.rpc_timeout_seconds):
                scope = await self.scope_resolver(link)
                try:
                    receipt = await scope.resolve_authorization(
                        link["conversation_id"],
                        link["sdk_authorization_request_id"],
                        "allow" if decision.state == "approved" else "deny",
                        decided_by=decision.decided_by,
                        reason=decision.reason[:500],
                    )
                except UnknownAuthorization:
                    return await self._unknown(item, scope)
                except UnknownConversation:
                    return await self._finish(item, "orphan", reason="sdk_conversation_missing")
                except AuthorizationConflict:
                    return await self._conflict(item, scope)
            if receipt.status == "late_ignored":
                return await self._finish(item, "late_ignored", receipt=asdict(receipt))
            if receipt.status not in {"applied", "duplicate"}:
                return await self._finish(item, "conflict", reason="unknown_sdk_resolution_receipt")
            if self.wakeup is not None:
                # Queue insertion is before the local acknowledgement. A crash can
                # duplicate a wakeup, never lose the only durable resolution intent.
                # Hosts still periodically inspect list_runnable for missed signals.
                async with asyncio.timeout(self.rpc_timeout_seconds):
                    await self.wakeup(link)
            body = (
                asdict(receipt)
                if is_dataclass(receipt)
                else {"status": receipt.status, "run_state": receipt.run_state}
            )
            return await self._finish(item, "applied", receipt=body)
        except asyncio.CancelledError:
            raise
        except SDKRoutingError:
            return await self._finish(item, "pending", reason="original_sdk_route_unavailable")
        except Exception as exc:
            # Exceptions are recorded by safe class only. No credentials, raw SQL
            # or tool arguments cross into audit metadata.
            return await self._finish(item, "pending", reason=type(exc).__name__[:100])

    async def _unknown(self, item: dict[str, Any], scope: Any) -> str:
        link = item["link"]
        try:
            state = await scope.pending_work(link["conversation_id"])
        except UnknownConversation:
            return await self._finish(item, "orphan", reason="sdk_conversation_missing")
        if state.run_id != link["run_id"]:
            return await self._finish(item, "orphan", reason="sdk_run_replaced_or_missing")
        if state.run_state == "cancelled":
            return await self._finish(item, "late_ignored", reason="sdk_run_cancelled_before_deferral")
        if state.run_state in {"completed", "failed"}:
            return await self._finish(item, "orphan", reason="sdk_run_terminal_without_deferral")
        return await self._finish(item, "pending", reason="sdk_deferral_not_committed")

    async def _conflict(self, item: dict[str, Any], scope: Any) -> str:
        """Distinguish a failed hook from a conflicting human SDK resolution.

        The SDK writes a failed authorization when the hook commits locally and
        then raises or times out. Its public event stream identifies that exact
        execution. Missing evidence leaves an explicit conflict for an operator;
        it is never interpreted as approval.
        """
        link = item["link"]
        after = 0
        for _ in range(20):
            page = await scope.read_events(link["conversation_id"], after=after, limit=1000)
            for event in page.events:
                if (
                    event.kind == "tool.authorization_failed"
                    and event.run_id == link["run_id"]
                    and event.data.get("execution_key") == link["execution_key"]
                    and event.data.get("authorization_request_id") == link["sdk_authorization_request_id"]
                ):
                    return await self._finish(item, "orphan", reason="sdk_hook_failed_after_local_commit")
            if len(page.events) < 1000 or page.next_cursor == after:
                break
            after = page.next_cursor
        return await self._finish(item, "conflict", reason="opposite_sdk_decision")
