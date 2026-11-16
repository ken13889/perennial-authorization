"""Proposed cross-project wire contract v1; executable, not an authorization engine.

This exact file is supplied in both handoffs. Ownership: authorization project.
Do not independently change either copy. Production publishes one versioned contract.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]*$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


def canonical_bytes(value: BaseModel | dict[str, JsonValue]) -> bytes:
    """Wire algorithm `python-json-v1`: not RFC 8785/JCS, not a signing algorithm.

    Persist these bytes when submitting; do not reconstruct from a rendered preview.
    Other language implementations must pass the supplied golden-byte fixtures.
    Hashes are integrity identifiers, never proof of permission or authenticity.
    """
    payload = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    return json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def content_digest(value: BaseModel | dict[str, JsonValue]) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


class ArtifactRef(StrictModel):
    artifact_id: Identifier = Field(description="Opaque retained artifact identity; not a presigned URL.")
    sha256: Sha256 = Field(description="Digest of exact artifact bytes.")
    media_type: str = Field(min_length=1, description="Content media type.")
    byte_size: int = Field(ge=0, description="Artifact size in bytes.")


class Actor(StrictModel):
    principal_id: Identifier = Field(description="Authenticated human/service/agent principal, supplied by trusted host.")
    owner_id: Identifier = Field(description="Authoritative tenant/owner scope.")
    role: Literal["application", "evaluation_trial", "observer", "service", "human"] = Field(
        description="Trusted purpose classification; never accepted from a model claim.")
    agent_id: Identifier | None = Field(default=None, description="Agent instance identity where applicable.")


class RunLink(StrictModel):
    environment_id: Identifier = Field(description="SDK/database deployment identity; disambiguates restored SDK IDs.")
    conversation_id: Identifier | None = Field(default=None, description="Continuum conversation ID.")
    run_id: Identifier | None = Field(default=None, description="Continuum run ID.")
    message_id: int | None = Field(default=None, ge=1, description="Durable message boundary if known.")
    tool_call_id: Identifier | None = Field(default=None, description="Model tool-call ID, if applicable.")
    execution_key: Identifier | None = Field(default=None, description="SDK stable execution key, if applicable.")
    sdk_authorization_request_id: Identifier | None = Field(default=None, description="SDK deferral identity.")
    experiment_id: Identifier | None = Field(default=None, description="Experiment grouping ID.")
    case_id: Identifier | None = Field(default=None, description="Comparable benchmark case.")
    trial_id: Identifier | None = Field(default=None, description="Independent trial identity.")


class ActionEnvelope(StrictModel):
    contract_version: Literal["1.0"] = Field(default="1.0", description="Cross-project wire version.")
    request_id: Identifier = Field(description="Caller-generated stable identity scoped to owner; different content conflicts.")
    action_kind: Identifier = Field(description="Registered operation, e.g. candidate.promote or tool.dispatch.")
    actor: Actor = Field(description="Trusted requesting principal.")
    run: RunLink = Field(description="Causal link and environment identity.")
    target_id: Identifier = Field(description="Exact resource being acted on.")
    target_environment: Identifier = Field(description="Exact destination, including production/test identity.")
    expected_target_revision: str | None = Field(default=None, description="Compare-and-set precondition; mandatory for promotion.")
    payload: dict[str, JsonValue] = Field(description="Validated exact arguments; action-specific registered schema required.")
    payload_schema_sha256: Sha256 = Field(description="Registered argument schema digest.")
    candidate_sha256: Sha256 | None = Field(default=None, description="Exact candidate manifest digest for candidate actions.")
    evidence: tuple[ArtifactRef, ...] = Field(default=(), description="Immutable evidence accessible to authorized reviewer.")
    policy_revision: Identifier = Field(description="Policy evaluated at request time; executor also checks current permissions.")
    review_deadline: AwareDatetime | None = Field(default=None, description="Null means unlimited review time; no automatic approval.")

    @model_validator(mode="after")
    def promotion_is_bound(self) -> ActionEnvelope:
        if self.action_kind == "candidate.promote" and (
            self.candidate_sha256 is None or self.expected_target_revision is None or not self.evidence
        ):
            raise ValueError("promotion requires candidate, target revision, and evidence")
        return self


class ApprovalDecision(StrictModel):
    contract_version: Literal["1.0"] = Field(default="1.0", description="Decision wire version.")
    decision_id: Identifier = Field(description="Immutable service-issued decision identity.")
    request_id: Identifier = Field(description="Request being decided.")
    action_sha256: Sha256 = Field(description="Digest of complete submitted ActionEnvelope.")
    state: Literal["approved", "denied", "cancelled", "expired"] = Field(description="Terminal review outcome.")
    decided_by: Identifier = Field(description="Authenticated reviewer or policy principal.")
    decided_at: AwareDatetime = Field(description="Audit timestamp.")
    execution_not_after: AwareDatetime | None = Field(default=None, description="Separate latest execution-start time; AAP approvals require one.")
    reason: str = Field(min_length=1, max_length=4000, description="Auditable decision reason.")
    provider_reference: str | None = Field(default=None, description="External provider request/decision reference.")


class ExecutionReceipt(StrictModel):
    execution_id: Identifier = Field(description="Stable effect attempt identity.")
    request_id: Identifier = Field(description="Approved request.")
    action_sha256: Sha256 = Field(description="Exact executed action digest.")
    state: Literal["claimed", "succeeded", "failed", "uncertain", "blocked"] = Field(
        description="Execution state; uncertain is never blindly retried.")
    recorded_at: AwareDatetime = Field(description="Receipt time.")
    result: ArtifactRef | None = Field(default=None, description="Retained effect result or diagnostic artifact.")


class ProviderCapabilities(StrictModel):
    supports_nonexpiring_review: bool = Field(description="Can preserve an actual pending review indefinitely.")
    supports_polling: bool = Field(description="Can reconcile decisions without webhook delivery.")
    supports_authenticated_notifications: bool = Field(description="Can authenticate decision notifications.")


class OperationContext(StrictModel):
    operation_id: Identifier = Field(description="Durable operation journal identity.")
    idempotency_key: Identifier = Field(description="Stable owner/operation-scoped key; input digest conflicts are rejected.")
    actor: Actor = Field(description="Authenticated invoker.")
    run: RunLink = Field(description="Run and experiment correlation.")
    cancellation_requested: bool = Field(default=False, description="Observed cancellation hint; provider must check live cancellation.")


class OperationReceipt(StrictModel):
    operation_id: Identifier = Field(description="Stable operation identity.")
    state: Literal["accepted", "running", "succeeded", "failed", "uncertain", "cancelled"] = Field(description="Durable operation state.")
    resource_ids: tuple[Identifier, ...] = Field(default=(), description="Created or located resources for reconciliation.")
    result: ArtifactRef | None = Field(default=None, description="Typed result artifact, where present.")


def verify_decision_binding(action: ActionEnvelope, decision: ApprovalDecision) -> None:
    """Binding check only. Caller MUST authenticate the source and enforce policy.

    Does not decide authorization, claim an effect, or check target CAS/revocation.
    """
    if action.request_id != decision.request_id or content_digest(action) != decision.action_sha256:
        raise ValueError("decision does not bind this action")
    if decision.state != "approved":
        raise PermissionError("action is not approved")
    if action.review_deadline is not None and decision.decided_at >= action.review_deadline:
        raise PermissionError("decision was made after review deadline")
