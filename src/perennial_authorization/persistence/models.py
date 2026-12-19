"""Owned persistence records. Host SDK/observer tables are never accessed."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Index, Integer, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class OwnerState(Base):
    __tablename__ = "owner_states"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    epoch: Mapped[str] = mapped_column(String(64))
    next_sequence: Mapped[int] = mapped_column(Integer, default=0)
    current_policy_revision: Mapped[str | None] = mapped_column(String(256))


class PrincipalRecord(Base):
    __tablename__ = "principals"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    body: Mapped[dict[str, Any]] = mapped_column(JSON)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)


class ApiCredential(Base):
    __tablename__ = "api_credentials"
    key_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    owner_id: Mapped[str] = mapped_column(String(256))
    principal_id: Mapped[str] = mapped_column(String(256))
    kind: Mapped[str] = mapped_column(String(32))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ReviewerGroup(Base):
    __tablename__ = "reviewer_groups"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    group_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    members: Mapped[list[str]] = mapped_column(JSON)


class GrantRecord(Base):
    __tablename__ = "resource_grants"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    grant_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(256), index=True)
    body: Mapped[dict[str, Any]] = mapped_column(JSON)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class ResourceRecord(Base):
    __tablename__ = "resource_bindings"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    target_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    target_environment: Mapped[str] = mapped_column(String(256), primary_key=True)
    body: Mapped[dict[str, Any]] = mapped_column(JSON)


class ActionSchema(Base):
    __tablename__ = "action_schemas"
    __table_args__ = (UniqueConstraint("owner_id", "action_kind", "version", name="uq_schema_version"),)
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    action_kind: Mapped[str] = mapped_column(String(256), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[str] = mapped_column(String(256))
    schema_document: Mapped[dict[str, Any]] = mapped_column(JSON)
    description: Mapped[str] = mapped_column(Text)


class PolicyRecord(Base):
    __tablename__ = "policy_revisions"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    revision: Mapped[str] = mapped_column(String(256), primary_key=True)
    body: Mapped[dict[str, Any]] = mapped_column(JSON)
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Action(Base):
    __tablename__ = "actions"
    __table_args__ = (UniqueConstraint("owner_id", "idempotency_key", name="uq_action_idempotency"),)
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(String(256))
    canonical: Mapped[bytes] = mapped_column(LargeBinary)
    sha256: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), default="pending")
    revision: Mapped[int] = mapped_column(Integer, default=1)
    provider_id: Mapped[str] = mapped_column(String(256), default="local")
    policy_reason: Mapped[str] = mapped_column(Text)
    reviewer_group: Mapped[str | None] = mapped_column(String(256))
    execution_state: Mapped[str] = mapped_column(String(32), default="not_started")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    review_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resource_binding: Mapped[dict[str, Any] | None] = mapped_column(JSON)


class Decision(Base):
    __tablename__ = "decisions"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    decision_id: Mapped[str] = mapped_column(String(256), unique=True)
    body: Mapped[dict[str, Any]] = mapped_column(JSON)
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ActionHold(Base):
    __tablename__ = "action_holds"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    active: Mapped[bool] = mapped_column(Boolean)
    reason: Mapped[str] = mapped_column(Text)
    updated_by: Mapped[str] = mapped_column(String(256))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ProviderInstance(Base):
    __tablename__ = "provider_instances"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(256))
    credential_ref: Mapped[str] = mapped_column(String(1024))
    base_url: Mapped[str] = mapped_column(String(2048))
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    callback_route_id: Mapped[str | None] = mapped_column(String(256), unique=True)


class ProviderRequest(Base):
    __tablename__ = "provider_requests"
    __table_args__ = (
        UniqueConstraint("owner_id", "provider_id", "upstream_request_id", name="uq_provider_request"),
        UniqueConstraint(
            "owner_id", "provider_id", "instance_id", "idempotency_key", name="uq_provider_idempotency"
        ),
    )
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(256))
    action_sha256: Mapped[str] = mapped_column(String(64))
    instance_id: Mapped[str] = mapped_column(String(256))
    idempotency_key: Mapped[str] = mapped_column(String(256))
    request_sha256: Mapped[str] = mapped_column(String(64))
    request_body: Mapped[dict[str, Any]] = mapped_column(JSON)
    upstream_request_id: Mapped[str | None] = mapped_column(String(256))
    execution_id: Mapped[str | None] = mapped_column(String(256))
    consume_key: Mapped[str | None] = mapped_column(String(256))
    consumption: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    last_response: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(64), default="pending")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    poll_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    poll_attempts: Mapped[int] = mapped_column(Integer, default=0)
    poll_error: Mapped[str | None] = mapped_column(String(256))


class SDKLink(Base):
    __tablename__ = "sdk_links"
    __table_args__ = (
        UniqueConstraint(
            "owner_id",
            "environment_id",
            "execution_key",
            "sdk_authorization_request_id",
            name="uq_sdk_binding",
        ),
    )
    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    owner_id: Mapped[str] = mapped_column(String(256))
    request_id: Mapped[str] = mapped_column(String(256))
    environment_id: Mapped[str] = mapped_column(String(256))
    execution_key: Mapped[str] = mapped_column(String(256))
    sdk_authorization_request_id: Mapped[str] = mapped_column(String(256))
    partition: Mapped[str] = mapped_column(String(256))
    profile_revision: Mapped[str] = mapped_column(String(256))
    tool_binding: Mapped[str] = mapped_column(String(256))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(32), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ResolutionIntent(Base):
    __tablename__ = "resolution_intents"
    __table_args__ = (UniqueConstraint("decision_id", "link_id", name="uq_resolution_intent"),)
    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    owner_id: Mapped[str] = mapped_column(String(256))
    request_id: Mapped[str] = mapped_column(String(256))
    link_id: Mapped[str] = mapped_column(String(256))
    decision_id: Mapped[str] = mapped_column(String(256))
    state: Mapped[str] = mapped_column(String(32), default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_fence: Mapped[int] = mapped_column(Integer, default=0)
    worker_id: Mapped[str | None] = mapped_column(String(256))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class DeliveryOutbox(Base):
    __tablename__ = "delivery_outbox"
    __table_args__ = (UniqueConstraint("owner_id", "logical_key", name="uq_delivery_logical"),)
    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    owner_id: Mapped[str] = mapped_column(String(256))
    request_id: Mapped[str] = mapped_column(String(256))
    kind: Mapped[str] = mapped_column(String(64))
    logical_key: Mapped[str] = mapped_column(String(512))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(32), default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_fence: Mapped[int] = mapped_column(Integer, default=0)
    worker_id: Mapped[str | None] = mapped_column(String(256))
    last_error: Mapped[str | None] = mapped_column(String(256))


class NotificationInbox(Base):
    __tablename__ = "notification_inbox"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    notification_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(256))
    body_sha256: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    processed: Mapped[bool] = mapped_column(Boolean, default=False)


class EffectClaim(Base):
    __tablename__ = "effect_claims"
    __table_args__ = (UniqueConstraint("owner_id", "execution_id", name="uq_execution_identity"),)
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(256))
    action_sha256: Mapped[str] = mapped_column(String(64))
    expected_target_revision: Mapped[str | None] = mapped_column(Text)
    executor_id: Mapped[str] = mapped_column(String(256))
    state: Mapped[str] = mapped_column(String(32))
    provider_consumption_id: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    dispatch_token: Mapped[str | None] = mapped_column(String(256))


class ExecutionRecord(Base):
    __tablename__ = "execution_receipts"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256))
    body: Mapped[dict[str, Any]] = mapped_column(JSON)
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reconciliation_proof: Mapped[dict[str, Any] | None] = mapped_column(JSON)


class FeedEntry(Base):
    __tablename__ = "feed_entries"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    decision_id: Mapped[str] = mapped_column(String(256))
    request_id: Mapped[str] = mapped_column(String(256))
    body: Mapped[dict[str, Any]] = mapped_column(JSON)


class Checkpoint(Base):
    __tablename__ = "checkpoints"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    consumer_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    cursor: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidencePin(Base):
    __tablename__ = "evidence_pins"
    owner_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    artifact_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64))
    reference: Mapped[dict[str, Any]] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(32), default="pending")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    owner_id: Mapped[str] = mapped_column(String(256), index=True)
    principal_id: Mapped[str] = mapped_column(String(256))
    request_id: Mapped[str | None] = mapped_column(String(256))
    event: Mapped[str] = mapped_column(String(128))
    details: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WorkerLease(Base):
    __tablename__ = "worker_leases"
    key: Mapped[str] = mapped_column(String(256), primary_key=True)
    worker_id: Mapped[str] = mapped_column(String(256))
    fence: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


Index("ix_actions_pending", Action.owner_id, Action.state, Action.created_at)
Index("ix_outbox_ready", DeliveryOutbox.kind, DeliveryOutbox.state, DeliveryOutbox.available_at)
Index("ix_resolution_ready", ResolutionIntent.state, ResolutionIntent.available_at)
Index("ix_sdk_action", SDKLink.owner_id, SDKLink.request_id)
Index("ix_pins_pending", EvidencePin.state, EvidencePin.updated_at)
