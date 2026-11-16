"""Fenced technical work, bounded retries and authoritative provider polling."""

from __future__ import annotations

import asyncio
import importlib
import logging
import math
from dataclasses import dataclass
from uuid import uuid4

from continuum_authorization_contracts import ExecutionReceipt
from sqlalchemy import select

from continuum_authorization.errors import AuthorizationError
from continuum_authorization.persistence.models import ProviderInstance
from continuum_authorization.providers.errors import ProviderError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WorkerResult:
    completed: int = 0
    deferred: int = 0
    blocked: int = 0
    expired: int = 0


class AuthorizationWorker:
    def __init__(
        self,
        service,
        *,
        providers=None,
        resolution_worker=None,
        notification_routes=None,
        worker_id: str | None = None,
    ):
        self.service = service
        self.providers = providers
        self.resolution_worker = resolution_worker
        self.notification_routes = notification_routes or {}
        self.worker_id = worker_id or "worker:" + uuid4().hex

    async def _deliver(self, item):
        owner, request_id, kind = item["owner_id"], item["request_id"], item["kind"]
        if kind == "evidence.pin":
            await self.service.reconcile_evidence(owner, request_id)
            return
        if kind == "evidence.release":
            await self.service.reconcile_evidence_release(owner, request_id)
            return
        if kind == "notification.deliver":
            route = self.notification_routes.get(item["payload"]["route_id"])
            if route is None:
                raise AuthorizationError(
                    "notification_unconfigured",
                    "No explicitly configured notification route exists.",
                    status_code=422,
                )
            await route.deliver(item["id"], owner, request_id, item["payload"])
            return
        if self.providers is None:
            raise AuthorizationError(
                "provider_unconfigured",
                "Selected provider runtime is unavailable.",
                status_code=503,
                retryable=True,
            )
        provider_id = item["payload"].get("provider_id")
        if kind == "aap.notification":
            await self.providers.process_notification(owner, provider_id, item["payload"]["notification_id"])
            return
        if kind == "provider.cancel":
            await self.providers.cancel_action(owner, request_id, provider_id)
            return
        provider = await self.providers.provider(owner, provider_id)
        action = await self.service.load_action(owner, request_id)
        context = self.providers.context(action)
        if kind == "provider.submit":
            await self.providers.submit_action(owner, request_id, provider_id)
        elif kind == "provider.outcome":
            await provider.report_execution(
                context, ExecutionReceipt.model_validate(item["payload"]["receipt"])
            )
        else:
            raise AuthorizationError(
                "unknown_delivery_kind", "The outbox work kind is not registered.", status_code=422
            )

    async def run_once(self, *, limit: int = 50) -> WorkerResult:
        if not 1 <= limit <= 500:
            raise ValueError("Worker batch must contain 1 to 500 items")
        completed = deferred = blocked = 0
        expired = await self.service.expire_due(limit=limit)
        # Lease one item at a time so waiting work does not consume another item's lease.
        for _ in range(limit):
            items = await self.service.lease_outbox(self.worker_id, limit=1, lease_seconds=30)
            if not items:
                break
            item = items[0]
            state, error_code, delay = "done", None, 0.1
            try:
                async with asyncio.timeout(20):
                    await self._deliver(item)
                completed += 1
            except (AuthorizationError, ProviderError) as exc:
                status = getattr(exc, "status_code", getattr(exc, "status", 500))
                retryable = exc.retryable or status >= 500 or status == 429
                state = "pending" if retryable else "blocked"
                error_code = exc.code
                retry_after = getattr(exc, "retry_after", None) or 0
                delay = max(1, min(300, 2 ** min(item["attempts"], 8)), retry_after)
                if not math.isfinite(delay) or delay > 31_536_000:
                    state, retryable, error_code, delay = "blocked", False, "retry_after_out_of_range", 300
                deferred += int(retryable)
                blocked += int(not retryable)
            except (TimeoutError, OSError):
                state, error_code, delay = (
                    "pending",
                    "delivery_interrupted",
                    min(300, 2 ** min(item["attempts"], 8)),
                )
                deferred += 1
            except Exception:
                # Keep a safe code, never remote response bodies or secret-bearing tracebacks.
                state, error_code, delay = "blocked", "delivery_failed_closed", 300
                blocked += 1
            try:
                await self.service.finish_outbox(
                    item["id"],
                    item["lease_fence"],
                    state=state,
                    retry_after_seconds=delay,
                    error_code=error_code,
                )
            except AuthorizationError as exc:
                if exc.code != "lease_lost":
                    raise
                # Another fenced worker owns recovery. Upstream calls use stable keys.
                logger.warning("worker lease lost during delivery acknowledgement")
        if self.providers is not None:
            async with self.service.database.sessions() as session:
                rows = (
                    await session.execute(
                        select(ProviderInstance.owner_id, ProviderInstance.provider_id).where(
                            ProviderInstance.enabled.is_(True)
                        )
                    )
                ).all()
            for owner_id, provider_id in rows:
                try:
                    async with asyncio.timeout(20):
                        result = await self.providers.poll_owner(owner_id, provider_id, limit=min(limit, 20))
                    completed += result.processed
                    deferred += result.deferred
                except (ProviderError, AuthorizationError, TimeoutError):
                    deferred += 1
        if self.resolution_worker is not None:
            await self.resolution_worker.run_once(limit=limit)
        return WorkerResult(completed, deferred, blocked, expired)


async def run_worker(*, once: bool = False) -> None:
    from continuum_authorization.config import Settings
    from continuum_authorization.persistence.database import Database
    from continuum_authorization.providers.registry import ProviderRuntime
    from continuum_authorization.secrets import EnvironmentSecrets
    from continuum_authorization.service import AuthorizationService

    settings = Settings.from_env()
    database = Database(
        settings.database_url.get_secret_value(), allow_sqlite=settings.environment != "production"
    )
    host = None
    if settings.host_factory:
        module, _, name = settings.host_factory.partition(":")
        host = getattr(importlib.import_module(module), name)()
    service = AuthorizationService(
        database, host=host, cursor_secret=settings.cursor_secret.get_secret_value().encode()
    )
    providers = ProviderRuntime(service, database)
    try:
        await database.check_ready()
        await providers.load_registered(
            EnvironmentSecrets(), allow_development_http=settings.environment != "production"
        )
        worker = AuthorizationWorker(service, providers=providers)
        while True:
            result = await worker.run_once()
            logger.info(
                "worker cycle complete: completed=%s deferred=%s blocked=%s expired=%s",
                result.completed,
                result.deferred,
                result.blocked,
                result.expired,
            )
            if once:
                return
            await asyncio.sleep(2)
    finally:
        await providers.aclose()
        await database.dispose()
