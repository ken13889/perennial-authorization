"""Trusted provider routing, callback inbox and authoritative reconciliation.

HTTP callback paths identify configured routes; event bodies never select a
local owner. Credentials and signing keys come from an injected secret resolver.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol
from uuid import UUID, uuid4

from perennial_authorization_contracts import ActionEnvelope, OperationContext
from pydantic import SecretStr
from sqlalchemy import select

from perennial_authorization.errors import AuthorizationError

from .aap import AAPBinding, AAPProvider
from .errors import ProviderConflict, ProviderError
from .http import AAPClient
from .journal import ProviderJournal
from .models import RequestResolvedEvent, WebhookVerification
from .webhooks import verify_webhook

if TYPE_CHECKING:
    from perennial_authorization.persistence.database import Database
    from perennial_authorization.service import AuthorizationService


class SecretResolver(Protocol):
    async def resolve(self, reference: str) -> SecretStr: ...


@dataclass(frozen=True)
class CallbackRegistration:
    route_id: str
    owner_id: str
    provider_id: str
    registration_id: UUID
    signing_secrets: tuple[SecretStr, ...] = field(repr=False)
    instance_id: UUID | None = None

    def __post_init__(self) -> None:
        UUID(self.route_id)
        if not self.signing_secrets or len(self.signing_secrets) > 3:
            raise ValueError("Configure one to three callback signing keys")


@dataclass(frozen=True)
class ReconciliationResult:
    processed: int = 0
    deferred: int = 0
    errors: tuple[str, ...] = ()


class ProviderRuntime:
    def __init__(self, service: AuthorizationService, database: Database) -> None:
        self.service = service
        self.database = database
        self.journal = ProviderJournal(database)
        self._providers: dict[tuple[str, str], AAPProvider] = {}
        self._callbacks: dict[str, CallbackRegistration] = {}
        self._credential_refs: dict[tuple[str, str], str] = {}
        self.load_errors: dict[tuple[str, str], str] = {}

    def register(
        self,
        provider: AAPProvider,
        *,
        callback: CallbackRegistration | None = None,
        credential_ref: str | None = None,
    ) -> None:
        key = (provider.binding.owner_id, provider.binding.provider_id)
        existing = self._providers.get(key)
        if existing and (
            existing.binding != provider.binding or existing.client.base_url != provider.client.base_url
        ):
            raise ProviderConflict("Pending provider routing may not be silently reassigned")
        self._providers[key] = provider
        if credential_ref is not None:
            self._credential_refs[key] = credential_ref
        if callback:
            if (
                callback.owner_id != key[0]
                or callback.provider_id != key[1]
                or callback.instance_id != provider.binding.instance_id
            ):
                raise ValueError("Callback registration must match the exact configured owner and instance")
            self.register_verification(callback)

    def register_verification(self, callback: CallbackRegistration) -> None:
        """Install expected registration before provisioning; no API calls occur.

        A callback without an instance can answer only signed registration
        challenges. Resolved notifications remain blocked until registration is
        activated against its configured, durable provider instance.
        """
        previous = self._callbacks.get(callback.route_id)
        if previous and (previous.owner_id, previous.provider_id, previous.registration_id) != (
            callback.owner_id,
            callback.provider_id,
            callback.registration_id,
        ):
            raise ProviderConflict("A callback route cannot be rebound across owners or registrations")
        self._callbacks[callback.route_id] = callback

    async def provider(self, owner_id: str, provider_id: str) -> AAPProvider:
        from perennial_authorization.persistence.models import ProviderInstance

        if (owner_id, provider_id) in self.load_errors:
            raise ProviderError(
                "provider_configuration_unavailable",
                "Selected provider configuration or secret is unavailable",
                status=503,
            )
        provider = self._providers.get((owner_id, provider_id))
        if provider is None:
            raise ProviderError(
                "provider_not_configured", "Selected provider is not configured for this owner", status=404
            )
        async with self.database.sessions() as session:
            row = await session.get(ProviderInstance, (owner_id, provider_id))
            if row is None or not row.enabled:
                raise ProviderError(
                    "provider_disabled", "Selected provider is disabled or unavailable", status=403
                )
            if (
                row.instance_id != str(provider.binding.instance_id)
                or row.base_url.rstrip("/") != provider.client.base_url
            ):
                raise ProviderConflict(
                    "Retained provider instance or endpoint differs from loaded trusted configuration"
                )
            expected_ref = self._credential_refs.get((owner_id, provider_id))
            if expected_ref is not None and row.credential_ref != expected_ref:
                raise ProviderError(
                    "provider_configuration_changed",
                    "Reload trusted provider credentials before continuing",
                    status=503,
                )
            if row.capabilities != (await provider.capabilities()).model_dump(mode="json"):
                raise ProviderConflict("Configured provider capability contract changed")
        return provider

    async def callback_handler(
        self, route_id: str, headers: Mapping[str, str] | Sequence[tuple[str, str]], raw_body: bytes
    ) -> dict:
        route = self._callbacks.get(route_id)
        if route is None:
            raise ProviderError("unknown_callback", "Callback route is not registered", status=404)
        try:
            verified = verify_webhook(
                raw_body,
                headers,
                signing_secrets=route.signing_secrets,
                expected_instance_id=route.instance_id,
                expected_registration_id=route.registration_id,
            )
        except ProviderError as exc:
            try:
                await self.service.record_internal_event(
                    route.owner_id,
                    "system:aap-webhook",
                    "provider.signature_failure"
                    if exc.code == "invalid_webhook_signature"
                    else "provider.callback_rejected",
                    {"provider_id": route.provider_id, "code": exc.code},
                )
            except Exception:
                # Authentication still rejects even when audit storage is unavailable.
                pass
            raise
        if isinstance(verified.message, RequestResolvedEvent):
            provider = await self.provider(route.owner_id, route.provider_id)
            if verified.message.instance_id != provider.binding.instance_id:
                raise ProviderConflict("Notification instance does not match its configured route")
        inserted = await self.journal.record_notification(route.owner_id, route.provider_id, verified)
        # The above transaction commits before returning an acknowledgement.
        if isinstance(verified.message, WebhookVerification):
            return {"challenge": str(verified.message.challenge)}
        return {"accepted": True, "duplicate": not inserted}

    @staticmethod
    def context(action: ActionEnvelope, *, operation_id: str | None = None) -> OperationContext:
        return OperationContext(
            operation_id=operation_id or action.request_id,
            idempotency_key=action.request_id,
            actor=action.actor,
            run=action.run,
        )

    async def prepare_for_guard(self, principal, detail, claim) -> str:
        """Pass to ``OperationGuard(prepare_provider=runtime.prepare_for_guard)``."""
        provider = await self.provider(principal.owner_id, detail.provider_id)
        context = OperationContext(
            operation_id=detail.action.request_id,
            idempotency_key=claim.execution_id,
            actor=principal.actor,
            run=detail.action.run,
        )
        receipt = await provider.prepare_execution(context, claim)
        if not receipt.provider_consumption_id:
            raise ProviderError(
                "provider_not_consumed", "Provider did not confirm the exact consumption attempt", status=409
            )
        await provider.assert_start_allowed(context, detail.action.request_id, claim.execution_id)
        return receipt.provider_consumption_id

    async def assert_for_guard(self, principal, detail, claim) -> None:
        """Fresh authenticated provider check immediately before a retained claim starts."""
        provider = await self.provider(principal.owner_id, detail.provider_id)
        context = OperationContext(
            operation_id=detail.action.request_id,
            idempotency_key=claim.execution_id,
            actor=principal.actor,
            run=detail.action.run,
        )
        await provider.assert_start_allowed(context, detail.action.request_id, claim.execution_id)

    async def _local_state(self, owner_id: str, request_id: str) -> str:
        from perennial_authorization.persistence.models import Action

        async with self.database.sessions() as session:
            action = await session.get(Action, (owner_id, request_id))
            if action is None:
                raise ProviderError("not_found", "Local action does not exist", status=404)
            return action.state

    async def submit_action(self, owner_id: str, request_id: str, provider_id: str):
        state = await self._local_state(owner_id, request_id)
        if state == "cancelled":
            return await self.cancel_action(owner_id, request_id, provider_id)
        record = await self.journal.get(owner_id, request_id)
        if state != "pending" and record is None:
            # Terminal local actions never create a new remote human review.
            return None
        provider = await self.provider(owner_id, provider_id)
        action = await self.service.load_action(owner_id, request_id)
        receipt = await provider.submit(self.context(action), action)
        # Cancellation can commit after the preflight check while HTTP is in
        # flight. Reconcile it again before acknowledging delivery.
        if await self._local_state(owner_id, request_id) == "cancelled":
            return await self.cancel_action(owner_id, request_id, provider_id)
        if receipt.decision:
            await self.service.apply_provider_decision(
                owner_id, request_id, receipt.decision, provider_id=provider_id
            )
        return receipt

    async def cancel_action(self, owner_id: str, request_id: str, provider_id: str):
        record = await self.journal.get(owner_id, request_id)
        if record is None:
            # No durable create intent exists. A racing submit rechecks local
            # cancellation after HTTP and performs its own cleanup.
            return None
        provider = await self.provider(owner_id, provider_id)
        action = await self.service.load_action(owner_id, request_id)
        context = self.context(action)
        if record.upstream_request_id is None:
            # Lost create acknowledgement: discover using the exact retained
            # key/body, then cancel. Never mint a replacement request identity.
            await provider.submit(context, action)
        receipt = await provider.cancel(context, request_id)
        if await self._local_state(owner_id, request_id) == "cancelled":
            if receipt.state != "cancelled":
                await self.service.record_internal_event(
                    owner_id,
                    "system:aap-worker",
                    "provider.cancellation_race",
                    {"provider_id": provider_id, "state": receipt.state},
                )
        elif receipt.decision:
            await self.service.apply_provider_decision(
                owner_id, request_id, receipt.decision, provider_id=provider_id
            )
        return receipt

    async def poll_owner(self, owner_id: str, provider_id: str, *, limit: int = 100) -> ReconciliationResult:
        provider = await self.provider(owner_id, provider_id)
        records = await self.journal.pending(owner_id, provider_id, limit=limit, now=provider.clock())
        processed = deferred = 0
        errors: list[str] = []
        for record in records:
            try:
                receipt = await (
                    provider.fetch(self.context(record.action), record.request_id)
                    if record.upstream_request_id
                    else self.submit_action(owner_id, record.request_id, provider_id)
                )
                if receipt is None:
                    processed += 1
                    continue
                if await self._local_state(owner_id, record.request_id) == "cancelled":
                    await self.cancel_action(owner_id, record.request_id, provider_id)
                    processed += 1
                    continue
                if receipt.decision:
                    await self.service.apply_provider_decision(
                        owner_id, record.request_id, receipt.decision, provider_id=provider_id
                    )
                    processed += 1
                else:
                    await self.journal.schedule_poll(owner_id, record.request_id, now=provider.clock())
                    deferred += 1
            except (ProviderError, AuthorizationError) as exc:
                await self.journal.record_poll_error(owner_id, record.request_id, exc, now=provider.clock())
                errors.append(exc.code)
                deferred += 1
        return ReconciliationResult(processed, deferred, tuple(errors))

    async def retry_poll(self, principal, request_id: str, reason: str) -> dict:
        """Authenticated administrator retry resets only technical polling state."""
        from perennial_authorization.identity import Principal
        from perennial_authorization.persistence.models import AuditLog, PrincipalRecord, ProviderRequest

        if not reason.strip() or len(reason) > 1000:
            raise ProviderError(
                "invalid_reason", "Polling retry requires a reason of at most 1000 characters"
            )
        async with self.database.transaction(principal.owner_id) as session:
            identity = await session.get(PrincipalRecord, (principal.owner_id, principal.principal_id))
            if identity is None or identity.disabled or principal.disabled:
                raise ProviderError("forbidden", "Current administrator identity is required", status=403)
            current = Principal.model_validate(identity.body)
            if (
                current.actor != principal.actor
                or "admin" not in current.scopes
                or "admin" not in principal.scopes
            ):
                raise ProviderError("forbidden", "Current administrator scope is required", status=403)
            row = await session.get(ProviderRequest, (principal.owner_id, request_id))
            if row is None:
                raise ProviderError("provider_request_missing", "Provider mapping does not exist", status=404)
            await self.journal.retry_poll(principal.owner_id, request_id, session=session)
            session.add(
                AuditLog(
                    id=f"audit:{uuid4().hex}",
                    owner_id=principal.owner_id,
                    principal_id=principal.principal_id,
                    request_id=request_id,
                    event="provider.poll_retried",
                    details={"provider_id": row.provider_id, "reason": reason},
                    created_at=datetime.now(UTC),
                )
            )
            return {"request_id": request_id, "provider_id": row.provider_id, "poll_ready": True}

    async def process_notification(self, owner_id: str, provider_id: str, notification_id: str) -> None:
        """Handle an ``aap.notification`` leased outbox item. Early callbacks retry."""
        from perennial_authorization.persistence.models import NotificationInbox

        async with self.database.sessions() as session:
            item = await session.get(NotificationInbox, (owner_id, provider_id, notification_id))
            if item is None:
                raise ProviderError(
                    "notification_missing", "Verified notification is not retained", status=404
                )
            if item.processed:
                return
            event = dict(item.payload)
            instance_id = item.instance_id
        if event.get("type") == "request.resolved":
            provider = await self.provider(owner_id, provider_id)
            row = await self.journal.find_upstream(owner_id, provider_id, instance_id, event["request_id"])
            if row is None:
                raise ProviderError(
                    "provider_mapping_pending",
                    "Early notification awaits its durable request mapping",
                    status=409,
                    retryable=True,
                )
            receipt = await provider.fetch(self.context(row.action), row.request_id)
            if receipt.decision is None:
                raise ProviderError(
                    "provider_decision_pending",
                    "Notification has no authoritative terminal decision yet",
                    status=409,
                    retryable=True,
                )
            await self.service.apply_provider_decision(
                owner_id, row.request_id, receipt.decision, provider_id=provider_id
            )
        async with self.database.transaction(owner_id) as session:
            item = await session.get(NotificationInbox, (owner_id, provider_id, notification_id))
            if item is not None:
                item.processed = True

    async def load_registered(self, secrets: SecretResolver, *, allow_development_http: bool = False) -> None:
        """Load each explicit registration independently; never call the provider.

        External configuration failures become visible holds. The separately
        selected local provider remains available without any external fallback.
        """
        from perennial_authorization.persistence.models import ProviderInstance

        async with self.database.sessions() as session:
            rows = (
                await session.scalars(select(ProviderInstance).where(ProviderInstance.enabled.is_(True)))
            ).all()
            records = [
                (
                    r.owner_id,
                    r.provider_id,
                    r.instance_id,
                    r.credential_ref,
                    r.base_url,
                    r.callback_route_id,
                    dict(r.config),
                )
                for r in rows
            ]
        for (
            owner_id,
            provider_id,
            instance_id,
            credential_ref,
            base_url,
            callback_route_id,
            config,
        ) in records:
            key = (owner_id, provider_id)
            client = None
            try:
                if config.get("callback_route_id") != callback_route_id:
                    raise ProviderConflict(
                        "Persisted callback routing differs from its unique registered route"
                    )
                credential = await secrets.resolve(credential_ref)
                callback = None
                if callback_route_id:
                    key_refs = config.get("signing_secret_refs", [])
                    callback = CallbackRegistration(
                        route_id=callback_route_id,
                        owner_id=owner_id,
                        provider_id=provider_id,
                        registration_id=UUID(config["registration_id"]),
                        instance_id=UUID(instance_id),
                        signing_secrets=tuple([await secrets.resolve(ref) for ref in key_refs]),
                    )
                    # Validate before installing, not on the first arriving message.
                    from .webhooks import decode_signing_secret

                    for signing_secret in callback.signing_secrets:
                        decode_signing_secret(signing_secret)
                client = AAPClient(
                    base_url,
                    credential,
                    allow_insecure=allow_development_http and bool(config.get("allow_insecure")),
                )
                provider = AAPProvider(
                    AAPBinding(owner_id, provider_id, UUID(instance_id)),
                    client,
                    self.journal,
                    confirm_consumption=self.service.confirm_provider_consumption,
                )
                previous = self._providers.get(key)
                self.register(provider, callback=callback, credential_ref=credential_ref)
                self.load_errors.pop(key, None)
                if previous is not None and previous.client is not client:
                    await previous.client.aclose()
                stale_routes = [
                    route_id
                    for route_id, route in self._callbacks.items()
                    if (route.owner_id, route.provider_id) == key and route_id != callback_route_id
                ]
                for route_id in stale_routes:
                    self._callbacks.pop(route_id)
            except Exception as exc:
                # Safe bounded codes only; never retain a secret resolver's text,
                # provider response body or stack trace in health or audit data.
                code = exc.code if isinstance(exc, ProviderError) else "provider_configuration_invalid"
                previous_code = self.load_errors.get(key)
                self.load_errors[key] = code
                failed = self._providers.pop(key, None)
                if failed is not None:
                    await failed.client.aclose()
                if client is not None and (failed is None or failed.client is not client):
                    await client.aclose()
                for route_id, route in list(self._callbacks.items()):
                    if (route.owner_id, route.provider_id) == key:
                        self._callbacks.pop(route_id)
                if previous_code != code:
                    try:
                        await self.service.record_internal_event(
                            owner_id,
                            "system:aap-config",
                            "provider.configuration_hold",
                            {"provider_id": provider_id, "code": code},
                        )
                    except Exception:
                        pass

    async def health(self, owner_id: str) -> list[dict]:
        """Owner-scoped operational status, without network requests or secrets."""
        from perennial_authorization.persistence.models import ProviderInstance, ProviderRequest

        async with self.database.sessions() as session:
            instances = (
                await session.scalars(
                    select(ProviderInstance)
                    .where(
                        ProviderInstance.owner_id == owner_id,
                    )
                    .order_by(ProviderInstance.provider_id)
                )
            ).all()
            result = []
            for instance in instances:
                key = (owner_id, instance.provider_id)
                provider = self._providers.get(key)
                error = self.load_errors.get(key)
                if provider is not None and (
                    instance.instance_id != str(provider.binding.instance_id)
                    or instance.base_url.rstrip("/") != provider.client.base_url
                    or self._credential_refs.get(key, instance.credential_ref) != instance.credential_ref
                ):
                    error = "provider_configuration_changed"
                latest_error = await session.scalar(
                    select(ProviderRequest)
                    .where(
                        ProviderRequest.owner_id == owner_id,
                        ProviderRequest.provider_id == instance.provider_id,
                        ProviderRequest.poll_error.is_not(None),
                    )
                    .order_by(ProviderRequest.updated_at.desc())
                    .limit(1)
                )
                next_poll = latest_error.poll_after if latest_error is not None else None
                if next_poll is not None and next_poll.tzinfo is None:
                    next_poll = next_poll.replace(tzinfo=UTC)
                result.append(
                    {
                        "provider_id": instance.provider_id,
                        "enabled": instance.enabled,
                        "configured": provider is not None,
                        "available": instance.enabled and provider is not None and error is None,
                        "configuration_error": error,
                        "last_poll_error": latest_error.poll_error if latest_error is not None else None,
                        "poll_held": latest_error is not None and latest_error.poll_after is None,
                        "poll_retry_at": next_poll.isoformat() if next_poll is not None else None,
                    }
                )
            return result

    async def aclose(self) -> None:
        for provider in self._providers.values():
            await provider.client.aclose()
