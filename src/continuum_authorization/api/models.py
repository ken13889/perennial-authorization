"""Versioned transport models for administration and review navigation."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from continuum_authorization_contracts import ExecutionReceipt, Identifier, StrictModel
from pydantic import AwareDatetime, Field


class CancelCommand(StrictModel):
    expected_revision: int = Field(ge=1, description="Revision of the reviewed request.")
    reason: str = Field(min_length=1, max_length=4000, description="Reason for cancellation.")


class HoldCommand(StrictModel):
    active: bool = Field(description="Block unstarted effects independently from the immutable decision.")
    reason: str = Field(min_length=1, max_length=4000, description="Auditable hold or release explanation.")


class CredentialCommand(StrictModel):
    principal_id: Identifier = Field(description="Existing principal in the authenticated owner's scope.")
    kind: Literal["service", "executor", "reviewer", "admin"] = Field(
        description="Additional credential scope ceiling."
    )
    expires_at: AwareDatetime | None = Field(default=None, description="Optional explicit credential expiry.")


class IssuedCredential(StrictModel):
    key_id: str = Field(description="Public revocation identifier.")
    token: str = Field(description="Secret returned once; store in a secret manager.")


class HealthStatus(StrictModel):
    status: Literal["ready", "alive"]
    version: str


class ReviewerGroupCommand(StrictModel):
    group_id: Identifier = Field(description="Trusted reviewer group identity.")
    members: list[Identifier] = Field(
        max_length=10000, description="Current principal IDs in the authenticated owner scope."
    )


class ReconcileCommand(StrictModel):
    receipt: ExecutionReceipt = Field(description="Exact terminal result established by the trusted host.")
    proof: dict = Field(
        description="Operator-attested host receipt, audit or inspection evidence; never an inferred timeout result."
    )


class ProviderRegistration(StrictModel):
    provider_id: Identifier = Field(
        description="Stable selected AAP configuration identity; local is reserved."
    )
    instance_id: UUID = Field(description="Official upstream AAP instance UUID.")
    base_url: str = Field(
        min_length=1, max_length=2048, description="Configured trusted AAP origin, HTTPS in production."
    )
    credential_ref: str = Field(
        pattern=r"^env:AUTH_SECRET_[A-Z0-9_]{1,128}$",
        description="Server secret reference; never the credential bytes.",
    )
    enabled: bool = Field(default=True, description="Disable to block new dispatch through this instance.")
    callback_route_id: UUID | None = Field(
        default=None, description="Optional unique configured callback path identity."
    )
    registration_id: UUID | None = Field(
        default=None, description="Expected signed webhook registration UUID."
    )
    signing_secret_refs: tuple[str, ...] = Field(
        default=(), max_length=3, description="Optional current and previous signing secret references."
    )


class RetryPollCommand(StrictModel):
    reason: str = Field(
        min_length=1,
        max_length=1000,
        description="Operator explanation after restoring the provider/configuration.",
    )


class RequeueCommand(StrictModel):
    expected_fence: int = Field(ge=0, description="Current blocked delivery fence inspected by the operator.")
