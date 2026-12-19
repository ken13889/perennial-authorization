"""Transactional authorization service, with no model inference or effect execution.

Remote checks occur outside transactions. Each effect still needs the host's own
permission and target compare-and-set at the actual resource boundary.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any
from urllib.parse import quote
from uuid import uuid4

from perennial_authorization_contracts import (
    ActionEnvelope,
    ActionPage,
    ActionReceipt,
    ApprovalDecision,
    ClaimReceipt,
    ClaimRequest,
    DispatchStartReceipt,
    ExecutionReceipt,
    Identifier,
    ProviderCapabilities,
    ReviewCommand,
    canonical_bytes,
    content_digest,
)
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import DateTime, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .claims.host import HostChecks, RejectingHost
from .errors import AuthorizationError, conflict, forbidden
from .identity import Principal, ResourceBinding, ResourceGrant
from .persistence.database import Database
from .persistence.models import (
    Action,
    ActionHold,
    ActionSchema,
    AuditLog,
    Decision,
    DeliveryOutbox,
    EffectClaim,
    EvidencePin,
    ExecutionRecord,
    FeedEntry,
    GrantRecord,
    NotificationInbox,
    OwnerState,
    PolicyRecord,
    PrincipalRecord,
    ProviderInstance,
    ProviderRequest,
    ResolutionIntent,
    ResourceRecord,
    ReviewerGroup,
    SDKLink,
)
from .policies.engine import evaluate, validate_payload, validate_schema
from .policies.models import PolicyDefinition, SchemaRegistration
from .reviews.models import ActionDetail, DecisionPage


def utcnow() -> datetime:
    return datetime.now(UTC)


def aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _safe_id(value: str) -> str:
    try:
        return TypeAdapter(Identifier).validate_python(value)
    except ValidationError:
        raise AuthorizationError(
            "invalid_identifier", "Identifier does not match the versioned contract.", status_code=422
        ) from None


def _require_utc(*values: datetime | None) -> None:
    if any(value is not None and value.utcoffset() != timedelta(0) for value in values):
        raise AuthorizationError("invalid_timestamp", "Wire timestamps must use UTC.", status_code=422)


def _audited(method):
    """Keep rejected CAS/binding attempts after the failed transaction rolls back."""

    @wraps(method)
    async def wrapped(self, principal: Principal, *args, **kwargs):
        try:
            return await method(self, principal, *args, **kwargs)
        except AuthorizationError as error:
            if error.status_code in (403, 409):
                request_id = args[0] if args and isinstance(args[0], str) else None
                try:
                    async with self.database.transaction(principal.owner_id) as session:
                        self._audit(
                            session,
                            principal.owner_id,
                            principal.principal_id,
                            request_id,
                            "operation.rejected",
                            {"operation": method.__name__, "code": error.code},
                        )
                except Exception:
                    # Authorization remains denied even when recording that denial fails.
                    pass
            raise

    return wrapped


class AuthorizationService:
    def __init__(
        self,
        database: Database,
        *,
        host: HostChecks | None = None,
        clock: Callable[[], datetime] = utcnow,
        review_base_url: str = "/review",
        cursor_secret: bytes | None = None,
    ):
        self.database = database
        self.host = host or RejectingHost()
        self.clock = clock
        self.review_base_url = review_base_url.rstrip("/")
        if cursor_secret is None or len(cursor_secret) < 32:
            raise ValueError("A stable cursor signing secret of at least 32 bytes is required.")
        self.cursor_secret = cursor_secret

    def _now(self) -> datetime:
        value = self.clock()
        if value.tzinfo is None:
            raise ValueError("The service clock must return an aware timestamp.")
        return value.astimezone(UTC)

    def _audit(
        self,
        session: AsyncSession,
        owner_id: str,
        principal_id: str,
        request_id: str | None,
        event: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        session.add(
            AuditLog(
                id="audit:" + uuid4().hex,
                owner_id=owner_id,
                principal_id=principal_id,
                request_id=request_id,
                event=event,
                details=details or {},
                created_at=self._now(),
            )
        )

    async def principal(self, owner_id: str, principal_id: str) -> Principal:
        async with self.database.sessions() as session:
            row = await session.get(PrincipalRecord, (owner_id, principal_id))
            if row is None or row.disabled:
                raise AuthorizationError(
                    "identity_revoked", "Identity is unavailable or revoked.", status_code=401
                )
            return Principal.model_validate(row.body)

    async def _fresh(self, session: AsyncSession, principal: Principal) -> Principal:
        row = await session.get(PrincipalRecord, (principal.owner_id, principal.principal_id))
        if row is None or row.disabled or principal.disabled:
            raise forbidden("Identity is unavailable or revoked.")
        fresh = Principal.model_validate(row.body)
        if fresh.disabled:
            raise forbidden("Identity is unavailable or revoked.")
        if fresh.actor != principal.actor:
            raise forbidden("Transport identity no longer matches its trusted registration.")
        # Credential kinds can narrow the registry's scopes. Reloading must never widen them.
        return fresh.model_copy(
            update={"scopes": fresh.scopes & principal.scopes, "groups": fresh.groups & principal.groups}
        )

    def _scope(self, principal: Principal, operation: str) -> None:
        if operation not in principal.scopes and "admin" not in principal.scopes:
            raise forbidden("The authenticated credential does not have the required scope.")

    async def _permission(
        self, session: AsyncSession, principal: Principal, action: ActionEnvelope, operation: str
    ) -> None:
        self._scope(principal, operation)
        if principal.owner_id != action.actor.owner_id:
            raise forbidden()
        resource = await session.get(
            ResourceRecord, (principal.owner_id, action.target_id, action.target_environment)
        )
        binding = ResourceBinding.model_validate(resource.body) if resource else None
        if binding is not None and not binding.enabled:
            raise forbidden("The trusted resource binding is disabled.")
        grants = (
            await session.scalars(
                select(GrantRecord).where(
                    GrantRecord.owner_id == principal.owner_id,
                    GrantRecord.principal_id == principal.principal_id,
                    GrantRecord.active.is_(True),
                )
            )
        ).all()
        for record in grants:
            grant = ResourceGrant.model_validate(record.body)

            def matches(value, options):
                return value in options or "*" in options

            if (
                grant.active
                and matches(operation, grant.operations)
                and matches(action.action_kind, grant.action_kinds)
                and matches(action.target_id, grant.target_ids)
                and matches(action.target_environment, grant.environments)
                and (
                    "*" in grant.project_ids
                    or binding is not None
                    and binding.project_id in grant.project_ids
                )
            ):
                return
        raise forbidden("No current resource grant permits this action and destination.")

    async def _row(
        self, session: AsyncSession, owner_id: str, request_id: str, *, lock: bool = False
    ) -> Action:
        query = select(Action).where(Action.owner_id == owner_id, Action.request_id == request_id)
        if lock:
            query = query.with_for_update()
        row = await session.scalar(query)
        if row is None:
            raise AuthorizationError("not_found", "Action is unavailable.", status_code=404)
        return row

    @staticmethod
    def _action(row: Action) -> ActionEnvelope:
        if hashlib.sha256(row.canonical).hexdigest() != row.sha256:
            raise AuthorizationError(
                "integrity_failure", "Stored action failed its integrity check.", status_code=503
            )
        return ActionEnvelope.model_validate_json(row.canonical)

    async def _receipt(self, session: AsyncSession, row: Action) -> ActionReceipt:
        decision = await session.get(Decision, (row.owner_id, row.request_id))
        return ActionReceipt(
            request_id=row.request_id,
            action_sha256=row.sha256,
            revision=row.revision,
            state=row.state,
            decision=ApprovalDecision.model_validate(decision.body) if decision else None,
            execution_state=row.execution_state,
            review_url=f"{self.review_base_url}/{quote(row.request_id, safe='')}",
        )

    async def _can_read(self, session: AsyncSession, principal: Principal, action: ActionEnvelope) -> None:
        self._scope(principal, "read")
        if principal.principal_id == action.actor.principal_id or "admin" in principal.scopes:
            return
        await self._permission(session, principal, action, "read")

    async def bootstrap_principal(self, principal: Principal) -> None:
        """Trusted one-time provisioning, intentionally unavailable as an HTTP route.

        Existing identities cannot be silently expanded by restarting a configuration.
        Changes require the administrative registration operation.
        """
        async with self.database.transaction(principal.owner_id) as session:
            existing = await session.get(PrincipalRecord, (principal.owner_id, principal.principal_id))
            if existing:
                if Principal.model_validate(existing.body) != principal:
                    raise conflict(
                        "identity_exists",
                        "Existing identity differs; use an authenticated administrative update.",
                    )
                return
            session.add(
                PrincipalRecord(
                    owner_id=principal.owner_id,
                    principal_id=principal.principal_id,
                    body=principal.model_dump(mode="json"),
                    disabled=principal.disabled,
                )
            )
            self._audit(session, principal.owner_id, "system:bootstrap", None, "identity.bootstrapped")

    @_audited
    async def register_principal(self, principal: Principal, identity: Principal) -> Principal:
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            if identity.owner_id != principal.owner_id:
                raise forbidden()
            row = await session.get(PrincipalRecord, (principal.owner_id, identity.principal_id))
            if row is None:
                row = PrincipalRecord(owner_id=principal.owner_id, principal_id=identity.principal_id)
                session.add(row)
            row.body = identity.model_dump(mode="json")
            row.disabled = identity.disabled
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "identity.updated",
                {"identity": identity.principal_id, "disabled": identity.disabled},
            )
        return identity

    @_audited
    async def set_grant(self, principal: Principal, grant: ResourceGrant) -> ResourceGrant:
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            if await session.get(PrincipalRecord, (principal.owner_id, grant.principal_id)) is None:
                raise AuthorizationError(
                    "identity_unknown", "Grant principal is not registered.", status_code=422
                )
            row = await session.get(GrantRecord, (principal.owner_id, grant.grant_id))
            if row is None:
                row = GrantRecord(owner_id=principal.owner_id, grant_id=grant.grant_id)
                session.add(row)
            row.principal_id = grant.principal_id
            row.body = grant.model_dump(mode="json")
            row.active = grant.active
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "grant.updated",
                {"grant_id": grant.grant_id, "active": grant.active},
            )
        return grant

    @_audited
    async def register_resource(self, principal: Principal, binding: ResourceBinding) -> ResourceBinding:
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            key = (principal.owner_id, binding.target_id, binding.target_environment)
            record = await session.get(ResourceRecord, key)
            if record is None:
                record = ResourceRecord(
                    owner_id=principal.owner_id,
                    target_id=binding.target_id,
                    target_environment=binding.target_environment,
                )
                session.add(record)
            elif record.body.get("revision") == binding.revision and record.body != binding.model_dump(
                mode="json"
            ):
                raise conflict(
                    "resource_revision_conflict", "Changed trusted resource bindings require a new revision."
                )
            record.body = binding.model_dump(mode="json")
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "resource.registered",
                {"target_id": binding.target_id, "revision": binding.revision},
            )
        return binding

    @_audited
    async def set_reviewer_group(self, principal: Principal, group_id: str, members: list[str]) -> None:
        _safe_id(group_id)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            for member in members:
                if await session.get(PrincipalRecord, (principal.owner_id, member)) is None:
                    raise AuthorizationError(
                        "identity_unknown", "Reviewer group member is not registered.", status_code=422
                    )
            row = await session.get(ReviewerGroup, (principal.owner_id, group_id))
            previous_members = set(row.members) if row else set()
            if row is None:
                row = ReviewerGroup(owner_id=principal.owner_id, group_id=group_id)
                session.add(row)
            row.members = sorted(set(members))
            for member in previous_members | set(members):
                identity_row = await session.get(PrincipalRecord, (principal.owner_id, member))
                if identity_row is None:
                    continue
                identity = Principal.model_validate(identity_row.body)
                groups = identity.groups | {group_id} if member in members else identity.groups - {group_id}
                identity_row.body = identity.model_copy(update={"groups": frozenset(groups)}).model_dump(
                    mode="json"
                )
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "reviewer_group.updated",
                {"group_id": group_id},
            )

    @_audited
    async def register_schema(self, principal: Principal, registration: SchemaRegistration) -> str:
        validate_schema(registration.schema_document)
        digest = content_digest(registration.schema_document)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            existing = await session.scalar(
                select(ActionSchema).where(
                    ActionSchema.owner_id == principal.owner_id,
                    ActionSchema.action_kind == registration.action_kind,
                    ActionSchema.version == registration.version,
                )
            )
            if existing:
                if existing.sha256 != digest or existing.description != registration.description:
                    raise conflict(
                        "schema_immutable",
                        "This schema version is already registered with different content.",
                    )
                return digest
            by_digest = await session.get(
                ActionSchema, (principal.owner_id, registration.action_kind, digest)
            )
            if by_digest:
                raise conflict(
                    "schema_immutable", "Identical schema is already registered under a different version."
                )
            session.add(
                ActionSchema(
                    owner_id=principal.owner_id,
                    action_kind=registration.action_kind,
                    sha256=digest,
                    version=registration.version,
                    schema_document=json.loads(canonical_bytes(registration.schema_document)),
                    description=registration.description,
                )
            )
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "schema.registered",
                {"digest": digest},
            )
        return digest

    @_audited
    async def register_policy(
        self, principal: Principal, policy: PolicyDefinition, *, activate: bool = True
    ) -> str:
        digest = content_digest(policy)
        if len({rule.rule_id for rule in policy.rules}) != len(policy.rules):
            raise AuthorizationError("invalid_policy", "Policy rule IDs must be unique.", status_code=422)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            row = await session.get(PolicyRecord, (principal.owner_id, policy.revision))
            if row and row.sha256 != digest:
                raise conflict("policy_immutable", "Policy revision already contains different rules.")
            if row is None:
                session.add(
                    PolicyRecord(
                        owner_id=principal.owner_id,
                        revision=policy.revision,
                        body=policy.model_dump(mode="json"),
                        sha256=digest,
                        created_at=self._now(),
                    )
                )
            if activate:
                owner = await session.get(OwnerState, principal.owner_id)
                owner.current_policy_revision = policy.revision
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                None,
                "policy.registered",
                {"revision": policy.revision, "activate": activate},
            )
        return digest

    async def _policy(
        self, session: AsyncSession, action: ActionEnvelope, *, current: bool = True
    ) -> PolicyDefinition:
        owner = await session.get(OwnerState, action.actor.owner_id)
        if current and (owner is None or owner.current_policy_revision != action.policy_revision):
            raise conflict("policy_changed", "Action must bind the current trusted policy revision.")
        row = await session.get(PolicyRecord, (action.actor.owner_id, action.policy_revision))
        if row is None:
            raise AuthorizationError("policy_unknown", "Action policy is not registered.", status_code=422)
        return PolicyDefinition.model_validate(row.body)

    def _outbox(
        self, session: AsyncSession, row: Action, kind: str, payload: dict[str, Any], suffix: str = ""
    ) -> None:
        key = f"{kind}:{row.request_id}:{suffix}"
        session.add(
            DeliveryOutbox(
                id="delivery:" + uuid4().hex,
                owner_id=row.owner_id,
                request_id=row.request_id,
                kind=kind,
                logical_key=key,
                payload=payload,
                state="pending",
                attempts=0,
                available_at=self._now(),
                lease_fence=0,
            )
        )

    async def _link(
        self, session: AsyncSession, row: Action, action: ActionEnvelope, link: dict[str, Any]
    ) -> SDKLink:
        data = json.loads(json.dumps(link, allow_nan=False))
        required = {
            "environment_id",
            "execution_key",
            "sdk_authorization_request_id",
            "partition",
            "profile_revision",
            "tool_binding",
        }
        if not required.issubset(data) or any(not data[field] for field in required):
            raise AuthorizationError("invalid_sdk_link", "Incomplete immutable SDK linkage.", status_code=422)
        for field in ("environment_id", "execution_key", "sdk_authorization_request_id"):
            if getattr(action.run, field) != data[field]:
                raise conflict("sdk_binding_mismatch", "SDK link does not match the submitted action.")
        key = content_digest(
            {
                "owner": row.owner_id,
                "environment": data["environment_id"],
                "execution": data["execution_key"],
                "authorization": data["sdk_authorization_request_id"],
            }
        )
        existing = await session.get(SDKLink, key)
        if existing:
            original_payload = {
                key: value for key, value in existing.payload.items() if key != "accepted_job"
            }
            if existing.request_id != row.request_id or original_payload != data:
                raise conflict(
                    "sdk_binding_conflict",
                    "A stable SDK execution is already bound to different action or profile semantics.",
                )
            return existing
        existing_execution = (
            await session.scalars(
                select(SDKLink).where(
                    SDKLink.owner_id == row.owner_id,
                    SDKLink.environment_id == data["environment_id"],
                    SDKLink.execution_key == data["execution_key"],
                )
            )
        ).all()
        if existing_execution:
            raise conflict(
                "sdk_binding_conflict",
                "Execution key cannot be rebound to a different authorization request.",
            )
        record = SDKLink(
            id=key,
            owner_id=row.owner_id,
            request_id=row.request_id,
            environment_id=data["environment_id"],
            execution_key=data["execution_key"],
            sdk_authorization_request_id=data["sdk_authorization_request_id"],
            partition=data["partition"],
            profile_revision=data["profile_revision"],
            tool_binding=data["tool_binding"],
            payload=data,
            state="pending",
            created_at=self._now(),
        )
        session.add(record)
        await session.flush()
        existing_decision = await session.get(Decision, (row.owner_id, row.request_id))
        if existing_decision:
            self._resolution(session, record, existing_decision)
        return record

    def _resolution(self, session: AsyncSession, link: SDKLink, decision: Decision) -> None:
        session.add(
            ResolutionIntent(
                id="resolve:" + uuid4().hex,
                owner_id=link.owner_id,
                request_id=link.request_id,
                link_id=link.id,
                decision_id=decision.decision_id,
                state="pending",
                attempts=0,
                available_at=self._now(),
                lease_fence=0,
                payload={},
            )
        )

    async def _terminal(self, session: AsyncSession, row: Action, decision: ApprovalDecision) -> None:
        if row.state != "pending":
            raise conflict("decision_conflict", "A terminal decision cannot be changed.")
        if decision.request_id != row.request_id or decision.action_sha256 != row.sha256:
            raise conflict("decision_binding", "Decision does not bind the exact stored action.")
        record = Decision(
            owner_id=row.owner_id,
            request_id=row.request_id,
            decision_id=decision.decision_id,
            body=decision.model_dump(mode="json"),
            sha256=content_digest(decision),
            created_at=self._now(),
        )
        session.add(record)
        row.state = decision.state
        row.revision += 1
        owner = await session.get(OwnerState, row.owner_id)
        owner.next_sequence += 1
        session.add(
            FeedEntry(
                owner_id=row.owner_id,
                sequence=owner.next_sequence,
                decision_id=decision.decision_id,
                request_id=row.request_id,
                body=decision.model_dump(mode="json"),
            )
        )
        for link in (
            await session.scalars(
                select(SDKLink).where(SDKLink.owner_id == row.owner_id, SDKLink.request_id == row.request_id)
            )
        ).all():
            self._resolution(session, link, record)
        self._audit(
            session,
            row.owner_id,
            decision.decided_by,
            row.request_id,
            "review." + decision.state,
            {"decision_id": decision.decision_id, "digest": row.sha256},
        )
        await session.flush()

    def _decision(self, row: Action, state: str, principal_id: str, reason: str) -> ApprovalDecision:
        return ApprovalDecision(
            decision_id="decision:" + uuid4().hex,
            request_id=row.request_id,
            action_sha256=row.sha256,
            state=state,
            decided_by=principal_id,
            decided_at=self._now(),
            reason=reason,
        )

    @_audited
    async def submit(
        self,
        principal: Principal,
        action: ActionEnvelope,
        idempotency_key: str,
        *,
        provider_id: str | None = None,
        sdk_link: dict[str, Any] | None = None,
    ) -> ActionReceipt:
        _safe_id(idempotency_key)
        _require_utc(action.review_deadline)
        action = ActionEnvelope.model_validate_json(canonical_bytes(action))
        raw, digest = canonical_bytes(action), content_digest(action)
        if len(raw) > 1048576:
            raise AuthorizationError("action_too_large", "Action exceeds the 1 MiB bound.", status_code=422)
        if len({reference.artifact_id for reference in action.evidence}) != len(action.evidence):
            raise AuthorizationError(
                "duplicate_evidence", "Every evidence identity must appear exactly once.", status_code=422
            )
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "submit")
            if principal.actor != action.actor:
                raise forbidden("Submitted actor, owner, role or agent does not match transport identity.")
            existing = await session.scalar(
                select(Action).where(
                    Action.owner_id == principal.owner_id,
                    or_(Action.request_id == action.request_id, Action.idempotency_key == idempotency_key),
                )
            )
            if existing:
                if (
                    existing.sha256 != digest
                    or existing.request_id != action.request_id
                    or existing.idempotency_key != idempotency_key
                ):
                    raise conflict(
                        "idempotency_conflict",
                        "Request ID or idempotency key already binds different immutable action bytes.",
                    )
                if provider_id is not None and provider_id != existing.provider_id:
                    raise conflict("provider_conflict", "A request cannot be rebound to another provider.")
                if sdk_link:
                    await self._link(session, existing, action, sdk_link)
                return await self._receipt(session, existing)
            await self._permission(session, principal, action, "submit")
            schema = await session.get(
                ActionSchema, (principal.owner_id, action.action_kind, action.payload_schema_sha256)
            )
            if schema is None:
                raise AuthorizationError(
                    "schema_unknown", "Action kind and schema digest are not registered.", status_code=422
                )
            validate_payload(schema.schema_document, action.payload)
            policy = await self._policy(session, action)
            resource = await session.get(
                ResourceRecord, (principal.owner_id, action.target_id, action.target_environment)
            )
            binding = resource.body if resource else None
            try:
                result = evaluate(
                    policy,
                    action,
                    project_id=binding.get("project_id") if binding else None,
                    resource_class=binding.get("resource_class") if binding else None,
                )
            except Exception:
                raise AuthorizationError(
                    "policy_unavailable", "Policy evaluation failed closed.", status_code=503
                ) from None
            if provider_id is None:
                provider_id = result.provider_id
            if provider_id != result.provider_id:
                raise forbidden("Provider selection does not match the trusted policy routing.")
            if provider_id != "local":
                provider = await session.get(ProviderInstance, (principal.owner_id, provider_id))
                if provider is None or not provider.enabled:
                    raise AuthorizationError(
                        "provider_unavailable",
                        "Selected approval provider is not available.",
                        status_code=503,
                    )
                capabilities = ProviderCapabilities.model_validate(provider.capabilities)
                if action.review_deadline is None and not capabilities.supports_nonexpiring_review:
                    raise AuthorizationError(
                        "unsupported_capability",
                        "Selected provider cannot preserve a nonexpiring review.",
                        status_code=422,
                    )
            row = Action(
                owner_id=principal.owner_id,
                request_id=action.request_id,
                idempotency_key=idempotency_key,
                canonical=raw,
                sha256=digest,
                state="pending",
                revision=1,
                provider_id=provider_id,
                policy_reason=result.reason,
                reviewer_group=result.reviewer_group,
                execution_state="not_started",
                created_at=self._now(),
                review_deadline=action.review_deadline,
                resource_binding=binding,
            )
            session.add(row)
            for ref in action.evidence:
                session.add(
                    EvidencePin(
                        owner_id=row.owner_id,
                        request_id=row.request_id,
                        artifact_id=ref.artifact_id,
                        sha256=ref.sha256,
                        reference=ref.model_dump(mode="json"),
                        state="pending",
                        updated_at=self._now(),
                    )
                )
            if action.evidence:
                self._outbox(session, row, "evidence.pin", {})
            await session.flush()
            if sdk_link:
                await self._link(session, row, action, sdk_link)
            if action.review_deadline is not None and self._now() >= action.review_deadline:
                await self._terminal(
                    session,
                    row,
                    self._decision(row, "expired", "system:deadline", "Explicit review deadline elapsed."),
                )
            elif result.effect in ("allow", "deny"):
                # Auto-allow does not create provider consent. External provider policies require review.
                if result.effect == "allow" and provider_id != "local":
                    raise AuthorizationError(
                        "invalid_policy", "External approval policy must request review.", status_code=422
                    )
                await self._terminal(
                    session,
                    row,
                    self._decision(
                        row,
                        "approved" if result.effect == "allow" else "denied",
                        "policy:" + policy.revision,
                        result.reason,
                    ),
                )
            elif provider_id != "local":
                self._outbox(session, row, "provider.submit", {"provider_id": provider_id})
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                row.request_id,
                "action.submitted",
                {"digest": digest, "provider": provider_id},
            )
            return await self._receipt(session, row)

    async def load_action(self, owner_id: str, request_id: str) -> ActionEnvelope:
        """Trusted internal worker read; HTTP callers must use detail with an identity."""
        async with self.database.sessions() as session:
            return self._action(await self._row(session, owner_id, request_id))

    async def get(self, principal: Principal, request_id: str) -> ActionReceipt:
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id)
            await self._can_read(session, principal, self._action(row))
            return await self._receipt(session, row)

    async def detail(self, principal: Principal, request_id: str) -> ActionDetail:
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id)
            action = self._action(row)
            await self._can_read(session, principal, action)
            pins = (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == principal.owner_id, EvidencePin.request_id == request_id
                    )
                )
            ).all()
            hold = await session.get(ActionHold, (principal.owner_id, request_id))
            return ActionDetail(
                action=action,
                receipt=await self._receipt(session, row),
                policy_reason=row.policy_reason,
                provider_id=row.provider_id,
                evidence_pins=[
                    {"artifact_id": pin.artifact_id, "sha256": pin.sha256, "state": pin.state} for pin in pins
                ],
                hold={"active": hold.active, "reason": hold.reason, "updated_by": hold.updated_by}
                if hold
                else None,
                resource_binding=row.resource_binding,
            )

    def _pending_cursor(
        self, owner_id: str, epoch: str, created_at: datetime, request_id: str
    ) -> str:
        raw = canonical_bytes(
            {
                "v": 1,
                "owner": owner_id,
                "epoch": epoch,
                "filter": "pending",
                "created_at": aware(created_at).isoformat(),
                "request_id": request_id,
            }
        )
        body = base64.urlsafe_b64encode(raw).rstrip(b"=")
        signature = hmac.new(self.cursor_secret, body, hashlib.sha256).digest()
        return (body + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode("ascii")

    def _decode_pending_cursor(
        self, cursor: str, owner_id: str, epoch: str
    ) -> tuple[datetime, str]:
        try:
            if len(cursor) > 4096:
                raise ValueError
            body, signature = cursor.encode("ascii").split(b".")
            expected = hmac.new(self.cursor_secret, body, hashlib.sha256).digest()
            actual = base64.urlsafe_b64decode(signature + b"=" * (-len(signature) % 4))
            if not hmac.compare_digest(expected, actual):
                raise ValueError
            data = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
            if (
                data.get("v") != 1
                or data.get("owner") != owner_id
                or data.get("epoch") != epoch
                or data.get("filter") != "pending"
                or type(data.get("request_id")) is not str
                or not data["request_id"]
            ):
                raise ValueError
            created_at = datetime.fromisoformat(data["created_at"])
            if created_at.utcoffset() != timedelta(0):
                raise ValueError
            return created_at, data["request_id"]
        except (ValueError, TypeError, KeyError, UnicodeError):
            raise AuthorizationError(
                "invalid_cursor", "Cursor is invalid for this owner or database epoch.", status_code=422
            ) from None

    async def pending(
        self,
        principal: Principal,
        *,
        limit: int = 100,
        after: str | None = None,
        scan_budget: int | None = None,
    ) -> ActionPage:
        """Return one bounded, oldest-first page of the authorized pending queue.

        Each database read is limited, so a reviewer with access only to later
        rows advances through signed keyset cursors instead of materializing the
        whole owner queue. Grant/group/resource authorization stays authoritative
        per row; the cursor makes skipped ineligible rows reachable later.
        """
        if not 1 <= limit <= 500:
            raise AuthorizationError("invalid_limit", "Limit must be between 1 and 500.", status_code=422)
        budget = scan_budget if scan_budget is not None else min(max(limit * 5, limit), 5000)
        if not limit <= budget <= 5000:
            raise AuthorizationError(
                "invalid_scan_budget",
                "Scan budget must be between the page limit and 5000.",
                status_code=422,
            )
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "read")
            owner = await session.get(OwnerState, principal.owner_id)
            if owner is None:
                return ActionPage(items=[], next_cursor=None, scanned=0)
            query = select(Action).where(Action.owner_id == principal.owner_id, Action.state == "pending")
            if after is not None:
                created_at, request_id = self._decode_pending_cursor(after, principal.owner_id, owner.epoch)
                query = query.where(
                    or_(
                        Action.created_at > created_at,
                        (Action.created_at == created_at) & (Action.request_id > request_id),
                    )
                )
            rows = (
                await session.scalars(
                    query.order_by(Action.created_at, Action.request_id).limit(budget)
                )
            ).all()
            included: list[Action] = []
            for row in rows:
                try:
                    await self._can_read(session, principal, self._action(row))
                except AuthorizationError:
                    continue
                included.append(row)
                if len(included) >= limit:
                    break
            exhausted = len(rows) < budget
            if included:
                anchor = included[-1]
                more = not (exhausted and anchor is rows[-1])
            elif rows:
                anchor = rows[-1]
                more = not exhausted
            else:
                anchor = None
                more = False
            receipts = [await self._receipt(session, row) for row in included]
            return ActionPage(
                items=receipts,
                next_cursor=(
                    self._pending_cursor(
                        principal.owner_id, owner.epoch, anchor.created_at, anchor.request_id
                    )
                    if more and anchor is not None
                    else None
                ),
                scanned=len(rows),
            )

    async def reconcile_evidence(self, owner_id: str, request_id: str) -> None:
        action = await self.load_action(owner_id, request_id)
        async with self.database.transaction(owner_id) as session:
            pins = (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == owner_id, EvidencePin.request_id == request_id
                    )
                )
            ).all()
            if any(pin.state in {"release_pending", "released"} for pin in pins):
                raise conflict(
                    "evidence_released", "This action's explicit retention release prevents reacquiring pins."
                )
        try:
            await self.host.pin_evidence(action)
            await self.host.verify_evidence(action)
        except AuthorizationError:
            raise
        except Exception:
            raise AuthorizationError(
                "evidence_unavailable",
                "Evidence retention backend failed closed.",
                status_code=503,
                retryable=True,
            ) from None
        async with self.database.transaction(owner_id) as session:
            await self._row(session, owner_id, request_id, lock=True)
            for pin in (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == owner_id, EvidencePin.request_id == request_id
                    )
                )
            ).all():
                if pin.state in {"release_pending", "released"}:
                    raise conflict(
                        "evidence_released",
                        "Evidence retention was released while acquisition was in progress.",
                    )
                pin.state = "held"
                pin.updated_at = self._now()
            self._audit(session, owner_id, "system:evidence", request_id, "evidence.pinned")

    @staticmethod
    def _retention_release_allowed(row: Action) -> bool:
        return row.state in {"denied", "cancelled", "expired"} or (
            row.state == "approved" and row.execution_state in {"succeeded", "failed"}
        )

    @_audited
    async def request_evidence_release(
        self, principal: Principal, request_id: str, *, reason: str
    ) -> dict[str, str]:
        if not reason.strip() or len(reason) > 4000:
            raise AuthorizationError(
                "invalid_reason", "Retention release requires an explicit bounded reason.", status_code=422
            )
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            if not self._retention_release_allowed(row):
                raise conflict(
                    "retention_required",
                    "Pending, unstarted approved or uncertain actions must retain their exact evidence.",
                )
            pins = (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == row.owner_id, EvidencePin.request_id == row.request_id
                    )
                )
            ).all()
            if not pins or all(pin.state == "released" for pin in pins):
                return {"request_id": request_id, "state": "released"}
            if all(pin.state == "release_pending" for pin in pins):
                return {"request_id": request_id, "state": "release_pending"}
            deliveries = (
                await session.scalars(
                    select(DeliveryOutbox).where(
                        DeliveryOutbox.owner_id == row.owner_id,
                        DeliveryOutbox.request_id == row.request_id,
                        DeliveryOutbox.kind == "evidence.pin",
                    )
                )
            ).all()
            if any(
                item.state == "pending"
                and item.lease_until is not None
                and aware(item.lease_until) > self._now()
                for item in deliveries
            ):
                raise conflict(
                    "evidence_pin_busy",
                    "A fenced evidence acquisition is still in flight; retry after its technical lease.",
                )
            for delivery in deliveries:
                if delivery.state in {"pending", "blocked"}:
                    delivery.state = "done"
                    delivery.lease_fence += 1
                    delivery.lease_until = None
                    delivery.last_error = "superseded_by_retention_release"
            for pin in pins:
                pin.state = "release_pending"
                pin.updated_at = self._now()
            self._outbox(session, row, "evidence.release", {"reason": reason})
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                row.request_id,
                "evidence.release_requested",
                {"reason": reason},
            )
            return {"request_id": request_id, "state": "release_pending"}

    async def reconcile_evidence_release(self, owner_id: str, request_id: str) -> None:
        async with self.database.transaction(owner_id) as session:
            row = await self._row(session, owner_id, request_id, lock=True)
            action = self._action(row)
            pins = (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == owner_id, EvidencePin.request_id == request_id
                    )
                )
            ).all()
            if not pins or all(pin.state == "released" for pin in pins):
                return
            if not self._retention_release_allowed(row) or any(
                pin.state != "release_pending" for pin in pins
            ):
                raise conflict("retention_required", "No valid explicit evidence release intent exists.")
        try:
            await self.host.release_evidence(action)
        except AuthorizationError:
            raise
        except Exception:
            raise AuthorizationError(
                "evidence_release_unavailable",
                "Trusted retention release could not be acknowledged.",
                status_code=503,
                retryable=True,
            ) from None
        async with self.database.transaction(owner_id) as session:
            row = await self._row(session, owner_id, request_id, lock=True)
            if not self._retention_release_allowed(row):
                raise conflict("retention_required", "Evidence cannot be released from an unresolved action.")
            pins = (
                await session.scalars(
                    select(EvidencePin).where(
                        EvidencePin.owner_id == owner_id, EvidencePin.request_id == request_id
                    )
                )
            ).all()
            for pin in pins:
                pin.state = "released"
                pin.updated_at = self._now()
            self._audit(session, owner_id, "system:evidence", request_id, "evidence.released")

    async def _verify_evidence(self, action: ActionEnvelope) -> None:
        if not action.evidence:
            return
        await self.reconcile_evidence(action.actor.owner_id, action.request_id)

    @_audited
    async def decide(self, principal: Principal, request_id: str, command: ReviewCommand) -> ActionReceipt:
        # Authorize first so an untrusted reviewer cannot induce evidence work.
        async with self.database.sessions() as session:
            fresh = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id)
            action = self._action(row)
            await self._review_permission(session, fresh, row, action)
        if command.decision == "approved":
            await self._verify_evidence(action)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            action = self._action(row)
            await self._review_permission(session, principal, row, action)
            if row.sha256 != command.action_sha256:
                raise conflict("action_digest_mismatch", "Reviewed digest differs from the immutable action.")
            if row.state != "pending":
                existing = await session.get(Decision, (row.owner_id, row.request_id))
                prior = ApprovalDecision.model_validate(existing.body)
                if (
                    prior.state == command.decision
                    and prior.decided_by == principal.principal_id
                    and prior.reason == command.reason
                    and command.expected_revision == row.revision - 1
                ):
                    return await self._receipt(session, row)
                raise conflict("decision_conflict", "Action already has an immutable terminal decision.")
            if row.revision != command.expected_revision:
                raise conflict("revision_conflict", "Review revision changed.")
            if row.review_deadline is not None and self._now() >= aware(row.review_deadline):
                await self._terminal(
                    session,
                    row,
                    self._decision(row, "expired", "system:deadline", "Explicit review deadline elapsed."),
                )
            else:
                await self._terminal(
                    session,
                    row,
                    self._decision(row, command.decision, principal.principal_id, command.reason),
                )
            return await self._receipt(session, row)

    async def _review_permission(
        self, session: AsyncSession, principal: Principal, row: Action, action: ActionEnvelope
    ) -> None:
        if row.provider_id != "local":
            raise forbidden("This action must be reviewed by its explicitly selected provider.")
        await self._permission(session, principal, action, "review")
        policy = await self._policy(session, action, current=False)
        if (
            policy.separate_requester_reviewer
            and action.target_environment in policy.production_environments
            and principal.principal_id == action.actor.principal_id
        ):
            raise forbidden("Production requester and reviewer must be separate identities.")
        if row.reviewer_group:
            group = await session.get(ReviewerGroup, (principal.owner_id, row.reviewer_group))
            if (
                group is None
                or principal.principal_id not in group.members
                or row.reviewer_group not in principal.groups
            ):
                raise forbidden("Identity is not a current member of the required reviewer group.")

    @_audited
    async def cancel(
        self,
        principal: Principal,
        request_id: str,
        *,
        expected_revision: int,
        reason: str = "Cancelled by requester.",
    ) -> ActionReceipt:
        if not reason.strip() or len(reason) > 4000:
            raise AuthorizationError(
                "invalid_reason", "Cancellation needs a bounded reason.", status_code=422
            )
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "cancel")
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            action = self._action(row)
            if principal.principal_id != action.actor.principal_id and "admin" not in principal.scopes:
                raise forbidden()
            if row.state == "cancelled" and expected_revision == row.revision - 1:
                return await self._receipt(session, row)
            if row.state != "pending" or row.revision != expected_revision:
                raise conflict(
                    "revision_conflict",
                    "Action is terminal or its revision changed; use an independent execution hold where appropriate.",
                )
            await self._terminal(
                session, row, self._decision(row, "cancelled", principal.principal_id, reason)
            )
            if row.provider_id != "local":
                self._outbox(session, row, "provider.cancel", {"provider_id": row.provider_id})
            return await self._receipt(session, row)

    async def apply_provider_decision(
        self, owner_id: str, request_id: str, decision: ApprovalDecision, *, provider_id: str
    ) -> ActionReceipt:
        _require_utc(decision.decided_at, decision.execution_not_after)
        action = await self.load_action(owner_id, request_id)
        if decision.state == "approved":
            await self._verify_evidence(action)
        async with self.database.transaction(owner_id) as session:
            row = await self._row(session, owner_id, request_id, lock=True)
            if provider_id == "local" or row.provider_id != provider_id:
                raise conflict("provider_binding", "Provider decision is routed to the wrong action.")
            if decision.request_id != request_id or decision.action_sha256 != row.sha256:
                raise conflict("decision_binding", "Provider decision does not bind this exact action.")
            if decision.state == "approved" and decision.execution_not_after is None:
                raise AuthorizationError(
                    "provider_contract",
                    "External approval requires an execution-start deadline.",
                    status_code=422,
                )
            if (
                decision.state == "approved"
                and decision.execution_not_after is not None
                and decision.execution_not_after <= decision.decided_at
            ):
                raise AuthorizationError(
                    "provider_contract",
                    "Execution-start deadline must follow the approval timestamp.",
                    status_code=422,
                )
            if (
                decision.state == "approved"
                and action.review_deadline is not None
                and decision.decided_at >= action.review_deadline
            ):
                raise conflict("review_expired", "Provider approved after the explicit review deadline.")
            if row.state != "pending":
                previous = await session.get(Decision, (owner_id, request_id))
                if previous.sha256 == content_digest(decision):
                    return await self._receipt(session, row)
                if row.state == "cancelled":
                    self._audit(
                        session, owner_id, "provider:" + provider_id, request_id, "provider.late_ignored"
                    )
                    return await self._receipt(session, row)
                raise conflict("decision_conflict", "Provider returned a conflicting terminal decision.")
            await self._terminal(session, row, decision)
            return await self._receipt(session, row)

    async def _host_checks(self, principal: Principal, action: ActionEnvelope) -> None:
        try:
            await self.host.check_permission(principal, action, "execute")
            await self.host.verify_evidence(action)
            current = await self.host.current_revision(action)
        except AuthorizationError:
            raise
        except Exception:
            raise AuthorizationError(
                "host_unavailable",
                "Current host permissions, evidence or target revision could not be verified.",
                status_code=503,
                retryable=True,
            ) from None
        if action.expected_target_revision is not None and current != action.expected_target_revision:
            raise conflict(
                "target_revision_conflict",
                "Trusted destination revision differs from the approved precondition.",
            )

    async def _claim_conditions(
        self, session: AsyncSession, principal: Principal, row: Action, request: ClaimRequest
    ) -> ActionEnvelope:
        action = self._action(row)
        await self._permission(session, principal, action, "execute")
        if row.sha256 != request.action_sha256:
            raise conflict("action_digest_mismatch", "Claim digest differs from the exact approved action.")
        if action.expected_target_revision != request.expected_target_revision:
            raise conflict(
                "target_revision_conflict", "Claim target precondition differs from the approved action."
            )
        if row.state != "approved":
            raise conflict("not_approved", "This action has no approved decision.")
        if row.provider_id != "local":
            provider = await session.get(ProviderInstance, (row.owner_id, row.provider_id))
            mapping = await session.get(ProviderRequest, (row.owner_id, row.request_id))
            if provider is None or not provider.enabled:
                raise AuthorizationError(
                    "provider_unavailable", "Selected provider is disabled or unavailable.", status_code=503
                )
            if (
                mapping is None
                or mapping.provider_id != row.provider_id
                or mapping.action_sha256 != row.sha256
                or mapping.instance_id != provider.instance_id
                or mapping.upstream_request_id is None
            ):
                raise conflict(
                    "provider_binding",
                    "Current provider registration no longer matches this action's immutable upstream request.",
                )
        hold = await session.get(ActionHold, (row.owner_id, row.request_id))
        if hold is not None and hold.active:
            raise conflict("action_held", "An independent execution hold blocks this action.")
        decision_row = await session.get(Decision, (row.owner_id, row.request_id))
        decision = ApprovalDecision.model_validate(decision_row.body)
        if decision.execution_not_after is not None and self._now() >= decision.execution_not_after:
            raise conflict(
                "execution_expired", "The approved execution-start window elapsed; a new review is required."
            )
        policy = await self._policy(session, action)
        resource = await session.get(
            ResourceRecord, (principal.owner_id, action.target_id, action.target_environment)
        )
        binding = resource.body if resource else None
        if binding != row.resource_binding:
            raise conflict(
                "resource_binding_changed", "Trusted resource/project identity changed after the proposal."
            )
        try:
            result = evaluate(
                policy,
                action,
                project_id=binding.get("project_id") if binding else None,
                resource_class=binding.get("resource_class") if binding else None,
            )
        except Exception:
            raise AuthorizationError(
                "policy_unavailable", "Current policy evaluation failed closed.", status_code=503
            ) from None
        if result.effect == "deny" or result.provider_id != row.provider_id:
            raise forbidden("Current policy no longer permits this action.")
        requester_row = await session.get(PrincipalRecord, (action.actor.owner_id, action.actor.principal_id))
        if requester_row is None or requester_row.disabled:
            raise forbidden("The original requesting principal was revoked.")
        requester = Principal.model_validate(requester_row.body)
        if requester.actor != action.actor:
            raise forbidden("The requesting principal identity changed.")
        await self._permission(session, requester, action, "submit")
        pins = (
            await session.scalars(
                select(EvidencePin).where(
                    EvidencePin.owner_id == row.owner_id, EvidencePin.request_id == row.request_id
                )
            )
        ).all()
        if len(pins) != len(action.evidence) or any(pin.state != "held" for pin in pins):
            raise conflict("evidence_not_pinned", "Required evidence retention has not been acknowledged.")
        return action

    @staticmethod
    def _claim_receipt(claim: EffectClaim) -> ClaimReceipt:
        state = claim.state if claim.state in {"prepared", "claimed", "blocked", "uncertain"} else "claimed"
        return ClaimReceipt(
            request_id=claim.request_id,
            execution_id=claim.execution_id,
            action_sha256=claim.action_sha256,
            state=state,
            provider_consumption_id=claim.provider_consumption_id,
        )

    @_audited
    async def claim(self, principal: Principal, request_id: str, request: ClaimRequest) -> ClaimReceipt:
        action = await self.load_action(principal.owner_id, request_id)
        async with self.database.sessions() as session:
            fresh = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id)
            await self._claim_conditions(session, fresh, row, request)
        await self._host_checks(fresh, action)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            await self._claim_conditions(session, principal, row, request)
            previous = await session.get(EffectClaim, (row.owner_id, row.request_id))
            if previous:
                if (
                    previous.execution_id != request.execution_id
                    or previous.executor_id != principal.principal_id
                ):
                    raise conflict(
                        "claim_conflict", "Another execution identity or executor owns this action attempt."
                    )
                if previous.state in {"uncertain", "blocked"}:
                    raise conflict(
                        "execution_" + previous.state,
                        "This attempt requires explicit reconciliation and cannot be dispatched again.",
                    )
                return self._claim_receipt(previous)
            other = await session.scalar(
                select(EffectClaim).where(
                    EffectClaim.owner_id == row.owner_id, EffectClaim.execution_id == request.execution_id
                )
            )
            if other:
                raise conflict(
                    "execution_identity_conflict", "Execution identity already belongs to another action."
                )
            claim = EffectClaim(
                owner_id=row.owner_id,
                request_id=row.request_id,
                execution_id=request.execution_id,
                action_sha256=row.sha256,
                expected_target_revision=request.expected_target_revision,
                executor_id=principal.principal_id,
                state="claimed" if row.provider_id == "local" else "prepared",
                created_at=self._now(),
            )
            session.add(claim)
            row.execution_state = "claimed"
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                row.request_id,
                "effect.intent",
                {"execution_id": request.execution_id, "provider": row.provider_id},
            )
            return self._claim_receipt(claim)

    async def confirm_provider_consumption(
        self, owner_id: str, request_id: str, execution_id: str, consumption_id: str
    ) -> ClaimReceipt:
        """Trusted provider adapter acknowledgement, never exposed as a public route."""
        async with self.database.transaction(owner_id) as session:
            row = await self._row(session, owner_id, request_id, lock=True)
            claim = await session.get(EffectClaim, (owner_id, request_id))
            if row.provider_id == "local" or claim is None or claim.execution_id != execution_id:
                raise conflict(
                    "consume_binding", "Consumption does not match a prepared external-provider claim."
                )
            if claim.provider_consumption_id is not None and claim.provider_consumption_id != consumption_id:
                raise conflict("consume_conflict", "Claim already has different provider consumption proof.")
            if claim.state in {"uncertain", "blocked", "failed", "succeeded"}:
                raise conflict(
                    "execution_terminal",
                    "Terminal or uncertain execution cannot be reopened by consumption replay.",
                )
            claim.provider_consumption_id = consumption_id
            claim.state = "claimed"
            self._audit(
                session,
                owner_id,
                "system:provider",
                request_id,
                "provider.consumed",
                {"execution_id": execution_id},
            )
            return self._claim_receipt(claim)

    @_audited
    async def check_dispatch(
        self, principal: Principal, request_id: str, request: ClaimRequest
    ) -> ClaimReceipt:
        action = await self.load_action(principal.owner_id, request_id)
        async with self.database.sessions() as session:
            fresh = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id)
            await self._claim_conditions(session, fresh, row, request)
        await self._host_checks(fresh, action)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            await self._claim_conditions(session, principal, row, request)
            claim = await session.get(EffectClaim, (principal.owner_id, request_id))
            self._dispatch_claim(principal, row, claim, request)
            return self._claim_receipt(claim)

    def _dispatch_claim(
        self, principal: Principal, row: Action, claim: EffectClaim | None, request: ClaimRequest
    ) -> None:
        if (
            claim is None
            or claim.execution_id != request.execution_id
            or claim.executor_id != principal.principal_id
        ):
            raise conflict("claim_conflict", "The current executor does not own this exact attempt.")
        if claim.state != "claimed":
            raise conflict(
                "claim_not_ready",
                "Execution claim is not ready; provider consumption or reconciliation is required.",
            )
        if row.provider_id != "local" and not claim.provider_consumption_id:
            raise conflict(
                "provider_not_consumed", "Selected provider approval must be consumed before dispatch."
            )
        if claim.started_at is not None:
            raise conflict(
                "dispatch_already_started",
                "The effect-start intent is durable; reconcile the host outcome instead of rerunning.",
            )

    @_audited
    async def mark_dispatch_started(
        self, principal: Principal, request_id: str, request: ClaimRequest
    ) -> DispatchStartReceipt:
        # Refresh host checks immediately before the atomic local start fence. The real
        # executor must still enforce target CAS atomically with its external mutation.
        await self.check_dispatch(principal, request_id, request)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            await self._claim_conditions(session, principal, row, request)
            claim = await session.get(EffectClaim, (principal.owner_id, request_id))
            self._dispatch_claim(principal, row, claim, request)
            claim.started_at = self._now()
            claim.dispatch_token = "fence:" + uuid4().hex
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                request_id,
                "effect.start_intent",
                {"execution_id": request.execution_id},
            )
            return DispatchStartReceipt(
                request_id=request_id,
                execution_id=request.execution_id,
                action_sha256=claim.action_sha256,
                dispatch_fence=claim.dispatch_token,
                started_at=claim.started_at,
            )

    @_audited
    async def report_execution(
        self, principal: Principal, request_id: str, receipt: ExecutionReceipt
    ) -> ActionReceipt:
        _require_utc(receipt.recorded_at)
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "execute")
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            claim = await session.get(EffectClaim, (principal.owner_id, request_id))
            if (
                claim is None
                or claim.execution_id != receipt.execution_id
                or claim.executor_id != principal.principal_id
            ):
                raise conflict(
                    "claim_conflict", "Only the current claimed executor can report this execution."
                )
            if receipt.request_id != request_id or receipt.action_sha256 != row.sha256:
                raise conflict("execution_binding", "Execution receipt does not bind this exact action.")
            previous = await session.get(ExecutionRecord, (principal.owner_id, receipt.execution_id))
            digest = content_digest(receipt)
            if previous:
                if previous.sha256 == digest:
                    return await self._receipt(session, row)
                prior = ExecutionReceipt.model_validate(previous.body)
                if prior.state != "claimed":
                    raise conflict(
                        "execution_receipt_conflict",
                        "Terminal or uncertain execution receipts are immutable; reconciliation requires proof.",
                    )
                if receipt.state == "claimed":
                    raise conflict(
                        "execution_receipt_conflict", "Changed duplicate claimed receipt conflicts."
                    )
            if receipt.state in {"succeeded", "failed"} and claim.started_at is None:
                raise conflict(
                    "execution_not_started", "No durable effect-start intent exists for this receipt."
                )
            if receipt.state == "blocked" and claim.started_at is not None:
                raise conflict(
                    "execution_may_have_started",
                    "An effect with a durable start intent must be reconciled, not relabeled pre-effect blocked.",
                )
            if previous is None:
                previous = ExecutionRecord(
                    owner_id=principal.owner_id,
                    execution_id=receipt.execution_id,
                    request_id=request_id,
                    created_at=self._now(),
                )
                session.add(previous)
            previous.body = receipt.model_dump(mode="json")
            previous.sha256 = digest
            row.execution_state = receipt.state
            claim.state = receipt.state
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                request_id,
                "effect." + receipt.state,
                {"execution_id": receipt.execution_id},
            )
            if row.provider_id != "local" and receipt.state in {"succeeded", "failed"}:
                self._outbox(
                    session,
                    row,
                    "provider.outcome",
                    {"provider_id": row.provider_id, "receipt": receipt.model_dump(mode="json")},
                    receipt.execution_id,
                )
            return await self._receipt(session, row)

    @_audited
    async def reconcile_execution(
        self, principal: Principal, request_id: str, receipt: ExecutionReceipt, *, proof: dict[str, Any]
    ) -> ActionReceipt:
        """Admin records a verified host receipt, without authorizing another attempt.

        The proof must carry an immutable reference/hash to the host's authoritative
        operation journal. It is audit data, never a retry flag.
        """
        _require_utc(receipt.recorded_at)
        if (
            receipt.state not in {"succeeded", "failed"}
            or not proof.get("artifact_id")
            or not proof.get("sha256")
        ):
            raise AuthorizationError(
                "invalid_reconciliation",
                "Reconciliation requires a terminal outcome and immutable host proof.",
                status_code=422,
            )
        if len(str(proof["sha256"])) != 64 or any(c not in "0123456789abcdef" for c in str(proof["sha256"])):
            raise AuthorizationError(
                "invalid_reconciliation", "Host proof must contain a SHA-256 digest.", status_code=422
            )
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            claim = await session.get(EffectClaim, (principal.owner_id, request_id))
            if (
                claim is None
                or claim.execution_id != receipt.execution_id
                or row.sha256 != receipt.action_sha256
                or receipt.request_id != request_id
            ):
                raise conflict("execution_binding", "Reconciliation does not bind the original attempt.")
            record = await session.get(ExecutionRecord, (principal.owner_id, receipt.execution_id))
            expected_proof = json.loads(canonical_bytes(proof))
            expected_digest = content_digest(receipt)
            if (
                claim.state == receipt.state
                and record is not None
                and record.sha256 == expected_digest
                and record.reconciliation_proof == expected_proof
            ):
                # Replaying the identical proof and terminal receipt is a safe
                # discovery, not a new attempt. This makes a lost reconciliation
                # acknowledgement restartable without granting another effect.
                return await self._receipt(session, row)
            if claim.started_at is None or claim.state not in {"uncertain", "claimed"}:
                raise conflict(
                    "execution_not_uncertain",
                    "Only a started unresolved attempt can be reconciled; replay the exact retained proof.",
                )
            if record is None:
                record = ExecutionRecord(
                    owner_id=principal.owner_id,
                    execution_id=receipt.execution_id,
                    request_id=request_id,
                    created_at=self._now(),
                )
                session.add(record)
            previous = record.body if record.body else None
            record.body = receipt.model_dump(mode="json")
            record.sha256 = expected_digest
            record.reconciliation_proof = json.loads(canonical_bytes(proof))
            row.execution_state = receipt.state
            claim.state = receipt.state
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                request_id,
                "effect.reconciled",
                {
                    "execution_id": receipt.execution_id,
                    "previous": previous,
                    "proof": proof,
                    "outcome": receipt.state,
                },
            )
            if row.provider_id != "local":
                self._outbox(
                    session,
                    row,
                    "provider.outcome",
                    {"provider_id": row.provider_id, "receipt": receipt.model_dump(mode="json")},
                    receipt.execution_id,
                )
            return await self._receipt(session, row)

    @_audited
    async def set_hold(
        self, principal: Principal, request_id: str, *, active: bool, reason: str
    ) -> ActionReceipt:
        if not reason.strip() or len(reason) > 4000:
            raise AuthorizationError(
                "invalid_reason", "Execution hold requires a bounded reason.", status_code=422
            )
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            row = await self._row(session, principal.owner_id, request_id, lock=True)
            hold = await session.get(ActionHold, (principal.owner_id, request_id))
            if hold is None:
                hold = ActionHold(owner_id=principal.owner_id, request_id=request_id)
                session.add(hold)
            hold.active, hold.reason = active, reason
            hold.updated_by, hold.updated_at = principal.principal_id, self._now()
            self._audit(
                session,
                row.owner_id,
                principal.principal_id,
                request_id,
                "effect.hold",
                {"active": active, "reason": reason},
            )
            return await self._receipt(session, row)

    def _cursor(self, owner_id: str, epoch: str, sequence: int) -> str:
        raw = canonical_bytes(
            {"v": 1, "owner": owner_id, "epoch": epoch, "after": sequence, "filter": "decisions"}
        )
        body = base64.urlsafe_b64encode(raw).rstrip(b"=")
        signature = hmac.new(self.cursor_secret, body, hashlib.sha256).digest()
        return (body + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode("ascii")

    def _decode_cursor(self, cursor: str, owner_id: str, epoch: str) -> int:
        try:
            if len(cursor) > 2048:
                raise ValueError
            body, signature = cursor.encode("ascii").split(b".")
            expected = hmac.new(self.cursor_secret, body, hashlib.sha256).digest()
            actual = base64.urlsafe_b64decode(signature + b"=" * (-len(signature) % 4))
            if not hmac.compare_digest(expected, actual):
                raise ValueError
            data = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
            if (
                data.get("v") != 1
                or data.get("owner") != owner_id
                or data.get("epoch") != epoch
                or data.get("filter") != "decisions"
                or type(data.get("after")) is not int
                or data["after"] < 0
            ):
                raise ValueError
            return data["after"]
        except (ValueError, TypeError, KeyError, UnicodeError):
            raise AuthorizationError(
                "invalid_cursor", "Cursor is invalid for this owner or database epoch.", status_code=422
            ) from None

    async def feed(self, principal: Principal, *, after: str | None = None, limit: int = 100) -> DecisionPage:
        if not 1 <= limit <= 500:
            raise AuthorizationError("invalid_limit", "Limit must be between 1 and 500.", status_code=422)
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "read")
            owner = await session.get(OwnerState, principal.owner_id)
            sequence = self._decode_cursor(after, principal.owner_id, owner.epoch) if after else 0
            rows = (
                await session.scalars(
                    select(FeedEntry)
                    .where(FeedEntry.owner_id == principal.owner_id, FeedEntry.sequence > sequence)
                    .order_by(FeedEntry.sequence)
                    .limit(limit)
                )
            ).all()
            # Feed entries contain action identities/digests, not confidential arguments.
            last = rows[-1].sequence if rows else sequence
            return DecisionPage(
                decisions=[ApprovalDecision.model_validate(row.body) for row in rows],
                next_cursor=self._cursor(principal.owner_id, owner.epoch, last),
            )

    async def expire_due(self, *, limit: int = 100) -> int:
        async with self.database.sessions() as session:
            candidates = (
                await session.execute(
                    select(Action.owner_id, Action.request_id)
                    .where(
                        Action.state == "pending",
                        Action.provider_id == "local",
                        Action.review_deadline.is_not(None),
                        Action.review_deadline <= self._now(),
                    )
                    .limit(limit)
                )
            ).all()
        count = 0
        for owner_id, request_id in candidates:
            async with self.database.transaction(owner_id) as session:
                row = await self._row(session, owner_id, request_id, lock=True)
                if (
                    row.state == "pending"
                    and row.review_deadline is not None
                    and aware(row.review_deadline) <= self._now()
                ):
                    await self._terminal(
                        session,
                        row,
                        self._decision(
                            row, "expired", "system:deadline", "Explicit review deadline elapsed."
                        ),
                    )
                    count += 1
        return count

    @staticmethod
    def _link_view(link: SDKLink) -> dict[str, Any]:
        return {
            **link.payload,
            "id": link.id,
            "owner_id": link.owner_id,
            "request_id": link.request_id,
            "environment_id": link.environment_id,
            "execution_key": link.execution_key,
            "sdk_authorization_request_id": link.sdk_authorization_request_id,
            "partition": link.partition,
            "profile_revision": link.profile_revision,
            "tool_binding": link.tool_binding,
            "state": link.state,
            "created_at": aware(link.created_at).isoformat(),
        }

    async def get_sdk_link(
        self,
        owner_id: str,
        environment_id: str,
        execution_key: str,
        sdk_authorization_request_id: str | None = None,
    ) -> dict[str, Any] | None:
        async with self.database.sessions() as session:
            query = select(SDKLink).where(
                SDKLink.owner_id == owner_id,
                SDKLink.environment_id == environment_id,
                SDKLink.execution_key == execution_key,
            )
            if sdk_authorization_request_id is not None:
                query = query.where(SDKLink.sdk_authorization_request_id == sdk_authorization_request_id)
            links = (await session.scalars(query)).all()
            if len(links) > 1:
                raise conflict(
                    "sdk_binding_ambiguous", "Execution linkage is ambiguous and requires investigation."
                )
            return self._link_view(links[0]) if links else None

    async def mark_sdk_link(
        self,
        owner_id: str,
        environment_id: str,
        execution_key: str,
        sdk_authorization_request_id: str,
        *,
        state: str,
    ) -> None:
        if state not in {"direct", "orphan", "resolved", "late_ignored", "conflict"}:
            raise ValueError("Unsupported SDK link transition.")
        async with self.database.transaction(owner_id) as session:
            link = await session.scalar(
                select(SDKLink)
                .where(
                    SDKLink.owner_id == owner_id,
                    SDKLink.environment_id == environment_id,
                    SDKLink.execution_key == execution_key,
                    SDKLink.sdk_authorization_request_id == sdk_authorization_request_id,
                )
                .with_for_update()
            )
            if link is None:
                raise AuthorizationError("not_found", "SDK linkage is unavailable.", status_code=404)
            if link.state not in {"pending", state}:
                raise conflict("sdk_link_terminal", "SDK linkage already has another terminal disposition.")
            link.state = state
            if state == "direct":
                intents = (
                    await session.scalars(
                        select(ResolutionIntent).where(
                            ResolutionIntent.link_id == link.id, ResolutionIntent.state == "pending"
                        )
                    )
                ).all()
                for intent in intents:
                    intent.state = "applied"
                    intent.payload = {"receipt": {"direct_hook": True}}
                    intent.lease_fence += 1
                    intent.lease_until = None
            self._audit(session, owner_id, "system:sdk", link.request_id, "sdk." + state)

    async def record_sdk_acceptance(
        self,
        owner_id: str,
        environment_id: str,
        execution_key: str,
        *,
        external_job_id: str,
        executor_ref: Any,
    ) -> None:
        async with self.database.transaction(owner_id) as session:
            links = (
                await session.scalars(
                    select(SDKLink)
                    .where(
                        SDKLink.owner_id == owner_id,
                        SDKLink.environment_id == environment_id,
                        SDKLink.execution_key == execution_key,
                    )
                    .with_for_update()
                )
            ).all()
            if len(links) != 1:
                raise conflict(
                    "sdk_binding_ambiguous", "Accepted work must match exactly one immutable SDK execution."
                )
            link = links[0]
            accepted = {"external_job_id": external_job_id, "executor_ref": executor_ref}
            existing = link.payload.get("accepted_job")
            if existing is not None and existing != accepted:
                raise conflict(
                    "sdk_acceptance_conflict", "Execution already accepted a different external job."
                )
            link.payload = {**link.payload, "accepted_job": accepted}
            self._audit(
                session,
                owner_id,
                "system:executor",
                link.request_id,
                "sdk.work_accepted",
                {"execution_key": execution_key},
            )

    async def lease_resolution_intents(
        self, worker_id: str, *, limit: int = 100, lease_seconds: int = 30
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500 or not 1 <= lease_seconds <= 300:
            raise ValueError("Worker lease bounds exceeded.")
        async with self.database.transaction() as session:
            now = self._now()
            rows = (
                await session.scalars(
                    select(ResolutionIntent)
                    .where(
                        ResolutionIntent.state == "pending",
                        ResolutionIntent.available_at <= now,
                        or_(ResolutionIntent.lease_until.is_(None), ResolutionIntent.lease_until <= now),
                    )
                    .order_by(ResolutionIntent.available_at, ResolutionIntent.id)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            ).all()
            result = []
            for row in rows:
                row.lease_fence += 1
                row.lease_until = now + timedelta(seconds=lease_seconds)
                row.worker_id = worker_id
                row.attempts += 1
                link = await session.get(SDKLink, row.link_id)
                decision = await session.get(Decision, (row.owner_id, row.request_id))
                result.append(
                    {
                        "id": row.id,
                        "owner_id": row.owner_id,
                        "request_id": row.request_id,
                        "link": self._link_view(link),
                        "decision": decision.body,
                        "lease_fence": row.lease_fence,
                        "attempts": row.attempts,
                    }
                )
            return result

    async def finish_resolution_intent(
        self,
        intent_id: str,
        lease_fence: int,
        *,
        state: str,
        receipt: Any = None,
        reason: str | None = None,
        retry_after_seconds: float = 5,
    ) -> None:
        if state not in {"pending", "applied", "late_ignored", "conflict", "orphan"}:
            raise ValueError("Unknown resolution state.")
        async with self.database.sessions() as session:
            owner_id = await session.scalar(
                select(ResolutionIntent.owner_id).where(ResolutionIntent.id == intent_id)
            )
        if owner_id is None:
            raise conflict("lease_lost", "Resolution intent is unavailable.")
        async with self.database.transaction(owner_id) as session:
            row = await session.get(ResolutionIntent, intent_id, with_for_update=True)
            if (
                row is None
                or row.state != "pending"
                or row.lease_fence != lease_fence
                or row.lease_until is None
                or aware(row.lease_until) <= self._now()
            ):
                raise conflict("lease_lost", "Resolution lease fence is stale.")
            row.state = state
            row.payload = {"receipt": receipt, "reason": (reason or "")[:1000]}
            row.lease_until = None
            row.available_at = self._now() + timedelta(seconds=max(0.1, min(300, retry_after_seconds)))
            if state != "pending":
                link = await session.get(SDKLink, row.link_id)
                link.state = {"applied": "resolved"}.get(state, state)
                self._audit(session, row.owner_id, "system:sdk", row.request_id, "sdk.resolution." + state)

    async def lease_outbox(
        self, worker_id: str, *, kind: str | None = None, limit: int = 100, lease_seconds: int = 30
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500 or not 1 <= lease_seconds <= 300:
            raise ValueError("Worker lease bounds exceeded.")
        async with self.database.transaction() as session:
            now = self._now()
            query = select(DeliveryOutbox).where(
                DeliveryOutbox.state == "pending",
                DeliveryOutbox.available_at <= now,
                or_(DeliveryOutbox.lease_until.is_(None), DeliveryOutbox.lease_until <= now),
            )
            if kind:
                query = query.where(DeliveryOutbox.kind == kind)
            rows = (
                await session.scalars(
                    query.order_by(DeliveryOutbox.available_at, DeliveryOutbox.id)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            ).all()
            result = []
            for row in rows:
                row.lease_fence += 1
                row.lease_until = now + timedelta(seconds=lease_seconds)
                row.worker_id, row.attempts = worker_id, row.attempts + 1
                result.append(
                    {
                        "id": row.id,
                        "owner_id": row.owner_id,
                        "request_id": row.request_id,
                        "kind": row.kind,
                        "payload": row.payload,
                        "lease_fence": row.lease_fence,
                        "attempts": row.attempts,
                    }
                )
            return result

    async def finish_outbox(
        self,
        item_id: str,
        lease_fence: int,
        *,
        state: str = "done",
        retry_after_seconds: float = 5,
        error_code: str | None = None,
    ) -> None:
        if state not in {"done", "pending", "blocked"}:
            raise ValueError("Unknown delivery state.")
        if not math.isfinite(retry_after_seconds) or not 0.1 <= retry_after_seconds <= 31_536_000:
            raise ValueError("Delivery retry delay must be finite and between 0.1 seconds and one year.")
        async with self.database.transaction() as session:
            row = await session.get(DeliveryOutbox, item_id, with_for_update=True)
            if (
                row is None
                or row.state != "pending"
                or row.lease_fence != lease_fence
                or row.lease_until is None
                or aware(row.lease_until) <= self._now()
            ):
                raise conflict("lease_lost", "Delivery lease fence is stale.")
            row.state = state
            row.lease_until = None
            row.available_at = self._now() + timedelta(seconds=retry_after_seconds)
            row.last_error = error_code[:256] if error_code else None

    async def list_unresolved_effects(
        self, principal: Principal, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise AuthorizationError("invalid_limit", "Limit must be between 1 and 500.", status_code=422)
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            claims = (
                await session.scalars(
                    select(EffectClaim)
                    .where(
                        EffectClaim.owner_id == principal.owner_id,
                        EffectClaim.state.in_(("prepared", "claimed", "uncertain")),
                    )
                    .order_by(EffectClaim.created_at, EffectClaim.request_id)
                    .limit(limit)
                )
            ).all()
            results = []
            for claim in claims:
                action = await self._row(session, principal.owner_id, claim.request_id)
                links = (
                    await session.scalars(
                        select(SDKLink).where(
                            SDKLink.owner_id == principal.owner_id, SDKLink.request_id == claim.request_id
                        )
                    )
                ).all()
                results.append(
                    {
                        "owner_id": principal.owner_id,
                        "request_id": claim.request_id,
                        "execution_id": claim.execution_id,
                        "action_sha256": claim.action_sha256,
                        "state": claim.state,
                        "provider_id": action.provider_id,
                        "started_at": aware(claim.started_at).isoformat() if claim.started_at else None,
                        "created_at": aware(claim.created_at).isoformat(),
                        "accepted_jobs": [
                            link.payload["accepted_job"] for link in links if "accepted_job" in link.payload
                        ],
                    }
                )
            return results

    async def list_blocked_deliveries(
        self, principal: Principal, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise AuthorizationError("invalid_limit", "Limit must be between 1 and 500.", status_code=422)
        async with self.database.sessions() as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            rows = (
                await session.scalars(
                    select(DeliveryOutbox)
                    .where(DeliveryOutbox.owner_id == principal.owner_id, DeliveryOutbox.state == "blocked")
                    .order_by(DeliveryOutbox.available_at, DeliveryOutbox.id)
                    .limit(limit)
                )
            ).all()
            return [
                {
                    "id": row.id,
                    "request_id": row.request_id,
                    "kind": row.kind,
                    "attempts": row.attempts,
                    "lease_fence": row.lease_fence,
                    "last_error": row.last_error,
                }
                for row in rows
            ]

    @_audited
    async def requeue_delivery(self, principal: Principal, item_id: str, *, expected_fence: int) -> None:
        async with self.database.transaction(principal.owner_id) as session:
            principal = await self._fresh(session, principal)
            self._scope(principal, "admin")
            row = await session.get(DeliveryOutbox, item_id, with_for_update=True)
            if row is None or row.owner_id != principal.owner_id:
                raise AuthorizationError("not_found", "Delivery is unavailable.", status_code=404)
            if row.state != "blocked" or row.lease_fence != expected_fence:
                raise conflict(
                    "delivery_revision_conflict", "Only the displayed blocked delivery may be requeued."
                )
            if row.kind not in {
                "provider.submit",
                "provider.cancel",
                "provider.outcome",
                "aap.notification",
                "evidence.pin",
                "evidence.release",
                "notification.deliver",
            }:
                raise conflict(
                    "delivery_not_retryable", "Delivery kind has no supported reconciliation path."
                )
            if row.kind == "evidence.pin":
                pins = (
                    await session.scalars(
                        select(EvidencePin).where(
                            EvidencePin.owner_id == row.owner_id, EvidencePin.request_id == row.request_id
                        )
                    )
                ).all()
                if any(pin.state in {"release_pending", "released"} for pin in pins):
                    raise conflict(
                        "evidence_released",
                        "Released evidence cannot be reacquired by requeuing old pin work.",
                    )
            row.state = "pending"
            row.available_at = self._now()
            row.lease_until = None
            row.lease_fence += 1
            self._audit(
                session,
                principal.owner_id,
                principal.principal_id,
                row.request_id,
                "delivery.requeued",
                {"delivery_id": row.id, "kind": row.kind},
            )

    async def record_internal_event(
        self, owner_id: str, principal_id: str, event: str, details: dict[str, Any] | None = None
    ) -> None:
        """Trusted worker observability; only bounded metadata, never source bodies."""
        if len(event) > 128 or len(canonical_bytes(details or {})) > 4096:
            raise ValueError("Audit metadata exceeds its bounded contract.")
        async with self.database.transaction(owner_id) as session:
            self._audit(session, owner_id, principal_id, None, event, details)

    async def stats(self, *, owner_id: str | None = None) -> dict[str, int | float]:
        async with self.database.sessions() as session:

            def scope(model):
                return [model.owner_id == owner_id] if owner_id is not None else []

            def count(model, *conditions):
                return select(func.count()).select_from(model).where(*scope(model), *conditions)

            pending = int(await session.scalar(count(Action, Action.state == "pending")) or 0)
            oldest = await session.scalar(
                select(func.min(Action.created_at)).where(*scope(Action), Action.state == "pending")
            )
            oldest_delivery = await session.scalar(
                select(func.min(DeliveryOutbox.available_at)).where(
                    *scope(DeliveryOutbox), DeliveryOutbox.state == "pending"
                )
            )
            oldest_notification = await session.scalar(
                select(func.min(NotificationInbox.received_at)).where(
                    *scope(NotificationInbox), NotificationInbox.processed.is_(False)
                )
            )
            if self.database.is_sqlite:
                latency = (func.julianday(Decision.created_at) - func.julianday(Action.created_at)) * 86400
                expiry = func.datetime(Decision.body["execution_not_after"].as_string()) <= func.datetime(
                    self._now().isoformat()
                )
            else:
                latency = func.extract("epoch", Decision.created_at - Action.created_at)
                expiry = (
                    cast(Decision.body["execution_not_after"].as_string(), DateTime(timezone=True))
                    <= self._now()
                )
            average_latency = await session.scalar(
                select(func.avg(latency))
                .select_from(Decision)
                .join(
                    Action,
                    (Action.owner_id == Decision.owner_id) & (Action.request_id == Decision.request_id),
                )
                .where(*scope(Decision))
            )
            return {
                "pending_reviews": pending,
                "oldest_pending_seconds": max(0.0, (self._now() - aware(oldest)).total_seconds())
                if oldest
                else 0.0,
                "decision_latency_seconds": max(0.0, float(average_latency or 0.0)),
                "approved_reviews": int(await session.scalar(count(Action, Action.state == "approved")) or 0),
                "denied_reviews": int(await session.scalar(count(Action, Action.state == "denied")) or 0),
                "pending_outbox": int(
                    await session.scalar(count(DeliveryOutbox, DeliveryOutbox.state == "pending")) or 0
                ),
                "blocked_outbox": int(
                    await session.scalar(count(DeliveryOutbox, DeliveryOutbox.state == "blocked")) or 0
                ),
                "outbox_lag_seconds": max(0.0, (self._now() - aware(oldest_delivery)).total_seconds())
                if oldest_delivery
                else 0.0,
                "pending_inbox": int(
                    await session.scalar(count(NotificationInbox, NotificationInbox.processed.is_(False)))
                    or 0
                ),
                "inbox_lag_seconds": max(0.0, (self._now() - aware(oldest_notification)).total_seconds())
                if oldest_notification
                else 0.0,
                "provider_delivery_errors": int(
                    await session.scalar(
                        count(
                            DeliveryOutbox,
                            DeliveryOutbox.kind.in_(
                                ("provider.submit", "provider.cancel", "provider.outcome", "aap.notification")
                            ),
                            DeliveryOutbox.last_error.is_not(None),
                        )
                    )
                    or 0
                ),
                "provider_poll_errors": int(
                    await session.scalar(count(ProviderRequest, ProviderRequest.poll_error.is_not(None))) or 0
                ),
                "signature_failures": int(
                    await session.scalar(count(AuditLog, AuditLog.event == "provider.signature_failure")) or 0
                ),
                "expired_execution_approvals": int(
                    await session.scalar(
                        count(Decision, Decision.body["state"].as_string() == "approved", expiry)
                    )
                    or 0
                ),
                "unresolved_sdk_deferrals": int(
                    await session.scalar(count(ResolutionIntent, ResolutionIntent.state == "pending")) or 0
                ),
                "orphan_sdk_links": int(await session.scalar(count(SDKLink, SDKLink.state == "orphan")) or 0),
                "uncertain_effects": int(
                    await session.scalar(count(Action, Action.execution_state == "uncertain")) or 0
                ),
                "unresolved_effect_intents": int(
                    await session.scalar(
                        count(EffectClaim, EffectClaim.state.in_(("prepared", "claimed", "uncertain")))
                    )
                    or 0
                ),
                "blocked_effects": int(
                    await session.scalar(count(Action, Action.execution_state == "blocked")) or 0
                ),
                "evidence_pin_debt": int(
                    await session.scalar(
                        count(EvidencePin, EvidencePin.state.in_(("pending", "release_pending")))
                    )
                    or 0
                ),
            }
