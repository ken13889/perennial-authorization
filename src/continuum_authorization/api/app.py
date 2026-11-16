"""Authenticated thin HTTP facade; effect authority remains in the operation core."""

from __future__ import annotations

import importlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import unquote, urlsplit
from uuid import uuid4

from continuum_authorization_contracts import (
    ActionEnvelope,
    ActionPage,
    ActionReceipt,
    ClaimReceipt,
    ClaimRequest,
    DispatchStartReceipt,
    ErrorResponse,
    ExecutionReceipt,
    Identifier,
    ProviderCapabilities,
    ReviewCommand,
)
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BeforeValidator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException

from continuum_authorization import __version__
from continuum_authorization.api.auth import DatabaseTokenBackend, IdentityBackend, unauthenticated
from continuum_authorization.api.middleware import SecurityMiddleware
from continuum_authorization.api.models import (
    CancelCommand,
    CredentialCommand,
    HealthStatus,
    HoldCommand,
    IssuedCredential,
    ProviderRegistration,
    ReconcileCommand,
    RequeueCommand,
    RetryPollCommand,
    ReviewerGroupCommand,
)
from continuum_authorization.config import Settings
from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal, ResourceBinding, ResourceGrant
from continuum_authorization.policies.models import PolicyDefinition, SchemaRegistration
from continuum_authorization.providers.errors import ProviderError
from continuum_authorization.reviews.evidence import EvidenceContent, read_text_evidence
from continuum_authorization.reviews.models import ActionDetail, DecisionPage

_bearer = HTTPBearer(auto_error=False)
_UI = Path(__file__).resolve().parents[1] / "ui"
ERROR_RESPONSES = {code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 413, 422, 503)}


async def authenticated(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthenticated()
    return await request.app.state.identity_backend.authenticate(credentials.credentials)


Auth = Annotated[Principal, Depends(authenticated)]
RequestIdentifier = Annotated[Identifier, BeforeValidator(unquote)]


def create_app(
    service,
    identity_backend: IdentityBackend,
    *,
    settings: Settings,
    manage_database: bool = False,
    callback_handler=None,
    provider_runtime=None,
    load_providers: bool = False,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await service.database.check_ready()
        if provider_runtime is not None and load_providers:
            from continuum_authorization.secrets import EnvironmentSecrets

            await provider_runtime.load_registered(
                EnvironmentSecrets(), allow_development_http=settings.environment != "production"
            )
        try:
            yield
        finally:
            if provider_runtime is not None:
                await provider_runtime.aclose()
            if manage_database:
                await service.database.dispose()

    app = FastAPI(
        title="Continuum Authorization",
        version=__version__,
        description="Durable nonexpiring reviews, exact action bindings and guarded effect claims.",
        lifespan=lifespan,
        responses=ERROR_RESPONSES,
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        SecurityMiddleware,
        max_body_bytes=settings.max_body_bytes,
        public_base_url=settings.public_base_url,
        timeout_seconds=settings.request_timeout_seconds,
    )
    app.state.service = service
    app.state.identity_backend = identity_backend

    @app.exception_handler(AuthorizationError)
    async def domain_error(request: Request, exc: AuthorizationError):
        headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
        return JSONResponse(
            ErrorResponse(
                code=exc.code, message=exc.message, operation_id=exc.operation_id, retryable=exc.retryable
            ).model_dump(mode="json"),
            status_code=exc.status_code,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Do not include input values: validation errors can otherwise disclose secrets.
        return JSONResponse(
            ErrorResponse(
                code="invalid_request",
                message="Request does not match the versioned schema.",
                retryable=False,
            ).model_dump(),
            status_code=422,
        )

    @app.exception_handler(ProviderError)
    async def provider_error(request: Request, exc: ProviderError):
        headers = {"Retry-After": str(max(1, int(exc.retry_after)))} if exc.retry_after else None
        return JSONResponse(
            ErrorResponse(code=exc.code, message=exc.message, retryable=exc.retryable).model_dump(),
            status_code=exc.status,
            headers=headers,
        )

    @app.exception_handler(IntegrityError)
    async def integrity_conflict(request: Request, exc: IntegrityError):
        return JSONResponse(
            ErrorResponse(
                code="persistence_conflict",
                message="The operation conflicts with an existing durable binding.",
                retryable=False,
            ).model_dump(),
            status_code=409,
        )

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse(
            ErrorResponse(
                code="http_error", message="The requested operation is unavailable.", retryable=False
            ).model_dump(),
            status_code=exc.status_code,
        )

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        return JSONResponse(
            ErrorResponse(
                code="service_unavailable",
                message="The operation could not be completed safely.",
                retryable=True,
            ).model_dump(),
            status_code=503,
        )

    @app.get("/health/live", response_model=HealthStatus, tags=["health"])
    async def live():
        return HealthStatus(status="alive", version=__version__)

    @app.get("/health/ready", response_model=HealthStatus, tags=["health"])
    async def ready():
        await service.database.check_ready()
        return HealthStatus(status="ready", version=__version__)

    @app.get("/v1/capabilities", response_model=ProviderCapabilities, tags=["actions"])
    async def capabilities(principal: Auth):
        return ProviderCapabilities(
            supports_nonexpiring_review=True,
            supports_polling=True,
            supports_authenticated_notifications=False,
        )

    @app.post("/v1/actions", response_model=ActionReceipt, tags=["actions"])
    async def submit(
        action: ActionEnvelope,
        principal: Auth,
        idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=256)],
    ):
        return await service.submit(principal, action, idempotency_key)

    @app.get("/v1/reviews", response_model=ActionPage, tags=["reviews"])
    async def pending(
        principal: Auth,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        after: str | None = None,
        scan_budget: Annotated[int | None, Query(ge=1, le=5000)] = None,
    ):
        return await service.pending(principal, limit=limit, after=after, scan_budget=scan_budget)

    @app.get("/v1/actions/{request_id:path}/detail", response_model=ActionDetail, tags=["reviews"])
    async def detail(request_id: RequestIdentifier, principal: Auth):
        return await service.detail(principal, request_id)

    @app.get(
        "/v1/actions/{request_id:path}/evidence/{artifact_id:path}",
        response_model=EvidenceContent,
        tags=["reviews"],
    )
    async def evidence(request_id: RequestIdentifier, artifact_id: RequestIdentifier, principal: Auth):
        return await read_text_evidence(service, principal, request_id, artifact_id)

    @app.post("/v1/actions/{request_id:path}/decision", response_model=ActionReceipt, tags=["reviews"])
    async def decide(request_id: RequestIdentifier, command: ReviewCommand, principal: Auth):
        return await service.decide(principal, request_id, command)

    @app.post("/v1/actions/{request_id:path}/cancel", response_model=ActionReceipt, tags=["actions"])
    async def cancel(request_id: RequestIdentifier, command: CancelCommand, principal: Auth):
        return await service.cancel(
            principal, request_id, expected_revision=command.expected_revision, reason=command.reason
        )

    @app.post("/v1/actions/{request_id:path}/claim", response_model=ClaimReceipt, tags=["execution"])
    async def claim(request_id: RequestIdentifier, command: ClaimRequest, principal: Auth):
        receipt = await service.claim(principal, request_id, command)
        if receipt.state == "prepared" and provider_runtime is not None:
            detail = await service.detail(principal, request_id)
            await provider_runtime.prepare_for_guard(principal, detail, command)
            return await service.claim(principal, request_id, command)
        return receipt

    @app.post("/v1/actions/{request_id:path}/execution", response_model=ActionReceipt, tags=["execution"])
    async def execution(request_id: RequestIdentifier, receipt: ExecutionReceipt, principal: Auth):
        return await service.report_execution(principal, request_id, receipt)

    @app.post(
        "/v1/actions/{request_id:path}/dispatch",
        response_model=DispatchStartReceipt,
        tags=["execution"],
    )
    async def dispatch(request_id: RequestIdentifier, command: ClaimRequest, principal: Auth):
        detail = await service.detail(principal, request_id)
        if detail.provider_id != "local":
            if provider_runtime is None:
                raise AuthorizationError(
                    "provider_unavailable",
                    "The configured provider must be checked before dispatch.",
                    status_code=503,
                )
            await provider_runtime.assert_for_guard(principal, detail, command)
        return await service.mark_dispatch_started(principal, request_id, command)

    @app.get("/v1/actions/{request_id:path}", response_model=ActionReceipt, tags=["actions"])
    async def action_receipt(request_id: RequestIdentifier, principal: Auth):
        return await service.get(principal, request_id)

    @app.get("/v1/decisions", response_model=DecisionPage, tags=["actions"])
    async def decisions(
        principal: Auth, after: str | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 100
    ):
        return await service.feed(principal, after=after, limit=limit)

    @app.post("/v1/admin/schemas", tags=["administration"])
    async def schema_registration(command: SchemaRegistration, principal: Auth):
        return {"schema_sha256": await service.register_schema(principal, command)}

    @app.post("/v1/admin/policies", tags=["administration"])
    async def policy_registration(command: PolicyDefinition, principal: Auth):
        result = await service.register_policy(principal, command)
        return {"revision": command.revision, "policy_sha256": result}

    @app.post("/v1/admin/principals", tags=["administration"])
    async def principal_registration(command: Principal, principal: Auth):
        await service.register_principal(principal, command)
        return {"principal_id": command.principal_id}

    @app.post("/v1/admin/grants", tags=["administration"])
    async def grant_registration(command: ResourceGrant, principal: Auth):
        await service.set_grant(principal, command)
        return {"grant_id": command.grant_id, "active": command.active}

    @app.post("/v1/admin/resources", response_model=ResourceBinding, tags=["administration"])
    async def resource_registration(command: ResourceBinding, principal: Auth):
        return await service.register_resource(principal, command)

    @app.post("/v1/admin/reviewer-groups", tags=["administration"])
    async def reviewer_group(command: ReviewerGroupCommand, principal: Auth):
        await service.set_reviewer_group(principal, command.group_id, command.members)
        return {"group_id": command.group_id}

    @app.get("/v1/admin/executions/unresolved", tags=["administration"])
    async def unresolved_executions(principal: Auth, limit: Annotated[int, Query(ge=1, le=500)] = 100):
        return await service.list_unresolved_effects(principal, limit=limit)

    @app.get("/v1/admin/deliveries/blocked", tags=["administration"])
    async def blocked_deliveries(principal: Auth, limit: Annotated[int, Query(ge=1, le=500)] = 100):
        return await service.list_blocked_deliveries(principal, limit=limit)

    @app.post("/v1/admin/deliveries/{delivery_id}/requeue", status_code=204, tags=["administration"])
    async def requeue_delivery(delivery_id: str, command: RequeueCommand, principal: Auth):
        await service.requeue_delivery(principal, delivery_id, expected_fence=command.expected_fence)
        return Response(status_code=204)

    @app.post("/v1/admin/provider-requests/{request_id:path}/retry", tags=["administration"])
    async def retry_poll(request_id: RequestIdentifier, command: RetryPollCommand, principal: Auth):
        if provider_runtime is None:
            raise AuthorizationError(
                "provider_unconfigured", "The configured provider runtime is unavailable.", status_code=503
            )
        return await provider_runtime.retry_poll(principal, request_id, command.reason)

    @app.post("/v1/admin/actions/{request_id:path}/release-evidence", tags=["administration"])
    async def release_evidence(request_id: RequestIdentifier, command: RetryPollCommand, principal: Auth):
        return await service.request_evidence_release(principal, request_id, reason=command.reason)

    @app.post(
        "/v1/admin/actions/{request_id:path}/reconcile", response_model=ActionReceipt, tags=["administration"]
    )
    async def reconcile(request_id: RequestIdentifier, command: ReconcileCommand, principal: Auth):
        return await service.reconcile_execution(principal, request_id, command.receipt, proof=command.proof)

    @app.post("/v1/admin/providers", tags=["administration"])
    async def register_provider(command: ProviderRegistration, principal: Auth):
        import re

        from continuum_authorization.persistence.models import AuditLog, PrincipalRecord, ProviderInstance

        parsed = urlsplit(command.base_url)
        if (
            command.provider_id == "local"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or parsed.scheme not in ({"https", "http"} if settings.environment != "production" else {"https"})
        ):
            raise AuthorizationError(
                "provider_configuration_invalid",
                "Configure an explicit trusted provider origin and identity.",
                status_code=422,
            )
        callbacks = command.callback_route_id is not None
        callback_parts = (callbacks, command.registration_id is not None, bool(command.signing_secret_refs))
        if any(callback_parts) and not all(callback_parts):
            raise AuthorizationError(
                "provider_configuration_invalid",
                "Callback configuration requires route, registration and signing secret references.",
                status_code=422,
            )
        if any(
            not re.fullmatch(r"env:AUTH_SECRET_[A-Z0-9_]{1,128}", ref) for ref in command.signing_secret_refs
        ):
            raise AuthorizationError(
                "provider_configuration_invalid", "Invalid signing secret reference.", status_code=422
            )
        config = {"allow_insecure": parsed.scheme == "http"}
        if callbacks:
            config.update(
                callback_route_id=str(command.callback_route_id),
                registration_id=str(command.registration_id),
                signing_secret_refs=list(command.signing_secret_refs),
            )
        async with service.database.transaction(principal.owner_id) as session:
            record = await session.get(PrincipalRecord, (principal.owner_id, principal.principal_id))
            if (
                record is None
                or record.disabled
                or "admin" not in principal.scopes
                or "admin" not in Principal.model_validate(record.body).scopes
            ):
                raise AuthorizationError(
                    "forbidden", "Current administrator scope is required.", status_code=403
                )
            provider = await session.get(ProviderInstance, (principal.owner_id, command.provider_id))
            if provider is not None and (
                provider.instance_id != str(command.instance_id)
                or provider.base_url.rstrip("/") != command.base_url.rstrip("/")
            ):
                raise AuthorizationError(
                    "provider_binding_conflict",
                    "Retained provider identity cannot be reassigned; register a new provider ID.",
                    status_code=409,
                )
            if callbacks:
                # Route IDs are process-wide and must not cross tenant boundaries.
                all_rows = (await session.scalars(select(ProviderInstance))).all()
                if any(
                    r.config.get("callback_route_id") == str(command.callback_route_id)
                    and (r.owner_id, r.provider_id) != (principal.owner_id, command.provider_id)
                    for r in all_rows
                ):
                    raise AuthorizationError(
                        "callback_conflict", "Callback route is already registered.", status_code=409
                    )
            if provider is None:
                provider = ProviderInstance(
                    owner_id=principal.owner_id,
                    provider_id=command.provider_id,
                    instance_id=str(command.instance_id),
                    base_url=command.base_url.rstrip("/"),
                )
                session.add(provider)
            provider.credential_ref = command.credential_ref
            provider.enabled = command.enabled
            provider.config = config
            provider.callback_route_id = str(command.callback_route_id) if command.callback_route_id else None
            provider.capabilities = {
                "supports_nonexpiring_review": False,
                "supports_polling": True,
                "supports_authenticated_notifications": True,
            }
            session.add(
                AuditLog(
                    id="audit:" + uuid4().hex,
                    owner_id=principal.owner_id,
                    principal_id=principal.principal_id,
                    request_id=None,
                    event="provider.configured",
                    details={"provider_id": command.provider_id, "enabled": command.enabled},
                    created_at=datetime.now(UTC),
                )
            )
        return {"provider_id": command.provider_id, "enabled": command.enabled, "reload_required": True}

    @app.post(
        "/v1/admin/actions/{request_id:path}/hold", response_model=ActionReceipt, tags=["administration"]
    )
    async def hold(request_id: RequestIdentifier, command: HoldCommand, principal: Auth):
        return await service.set_hold(principal, request_id, active=command.active, reason=command.reason)

    @app.post("/v1/admin/credentials", response_model=IssuedCredential, tags=["administration"])
    async def issue_credential(command: CredentialCommand, principal: Auth):
        if not isinstance(identity_backend, DatabaseTokenBackend):
            raise AuthorizationError(
                "unsupported_backend",
                "Credential management requires database authentication.",
                status_code=422,
            )
        key_id, token = await identity_backend.issue(
            principal, command.principal_id, command.kind, expires_at=command.expires_at
        )
        return IssuedCredential(key_id=key_id, token=token)

    @app.delete("/v1/admin/credentials/{key_id}", status_code=204, tags=["administration"])
    async def revoke_credential(key_id: str, principal: Auth):
        if not isinstance(identity_backend, DatabaseTokenBackend):
            raise AuthorizationError(
                "unsupported_backend",
                "Credential management requires database authentication.",
                status_code=422,
            )
        await identity_backend.revoke(principal, key_id)
        return Response(status_code=204)

    @app.get("/v1/providers/health", tags=["providers"])
    async def provider_health(principal: Auth):
        if not ({"read", "admin"} & principal.scopes):
            raise AuthorizationError(
                "forbidden", "Read scope is required for provider health.", status_code=403
            )
        return await provider_runtime.health(principal.owner_id) if provider_runtime is not None else []

    @app.get(
        "/v1/providers/{provider_id}/capabilities", response_model=ProviderCapabilities, tags=["providers"]
    )
    async def provider_capabilities(provider_id: str, principal: Auth):
        if provider_id == "local":
            return await capabilities(principal)
        if provider_runtime is None:
            raise AuthorizationError(
                "provider_unconfigured", "Provider runtime is not configured.", status_code=422
            )
        provider = await provider_runtime.provider(principal.owner_id, provider_id)
        return await provider.capabilities()

    @app.post("/v1/providers/{provider_id}/notifications", tags=["providers"])
    async def provider_notification(provider_id: str, request: Request):
        handler = callback_handler or (provider_runtime.callback_handler if provider_runtime else None)
        if handler is None:
            raise AuthorizationError(
                "not_found", "No callback is registered at this endpoint.", status_code=404
            )
        headers = [
            (name.decode("latin1"), value.decode("latin1")) for name, value in request.scope["headers"]
        ]
        result = await handler(provider_id, headers, await request.body())
        return JSONResponse(
            result or {"accepted": True}, status_code=200 if result and "challenge" in result else 202
        )

    @app.get("/review", include_in_schema=False)
    async def review_home():
        return FileResponse(_UI / "index.html")

    @app.get("/review/app.js", include_in_schema=False)
    async def review_js():
        return FileResponse(_UI / "app.js", media_type="text/javascript")

    @app.get("/review/style.css", include_in_schema=False)
    async def review_style():
        return FileResponse(_UI / "style.css", media_type="text/css")

    @app.get("/review/{request_id:path}", include_in_schema=False)
    async def review_action(request_id: str):
        return FileResponse(_UI / "index.html")

    @app.get("/metrics", include_in_schema=False)
    async def metrics(principal: Auth):
        if "admin" not in principal.scopes:
            raise AuthorizationError(
                "forbidden", "Administrator scope is required for operational metrics.", status_code=403
            )
        values = await service.stats(owner_id=principal.owner_id)
        lines = []
        for name, value in values.items():
            lines.extend(
                [f"# TYPE continuum_authorization_{name} gauge", f"continuum_authorization_{name} {value}"]
            )
        return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    return app


def app_factory() -> FastAPI:
    from continuum_authorization.persistence.database import Database
    from continuum_authorization.providers.registry import ProviderRuntime
    from continuum_authorization.service import AuthorizationService

    settings = Settings.from_env()
    database = Database(
        settings.database_url.get_secret_value(), allow_sqlite=settings.environment != "production"
    )
    host = None
    if settings.host_factory:
        module, sep, name = settings.host_factory.partition(":")
        if not sep:
            raise ValueError("AUTH_HOST_FACTORY must be a trusted module:factory")
        host = getattr(importlib.import_module(module), name)()
    service = AuthorizationService(
        database,
        host=host,
        cursor_secret=settings.cursor_secret.get_secret_value().encode(),
        review_base_url=settings.public_base_url.rstrip("/") + "/review",
    )
    providers = ProviderRuntime(service, database)
    return create_app(
        service,
        DatabaseTokenBackend(service),
        settings=settings,
        manage_database=True,
        provider_runtime=providers,
        load_providers=True,
    )
