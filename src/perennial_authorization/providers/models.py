"""Strict AAP 1.0 wire objects, separate from our public action contract.

Source: pinned official OpenAPI in ``aap_openapi.yaml``. Optional properties are
omitted on serialization; the upstream specification does not permit JSON null.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    SecretStr,
    model_validator,
)

AAP_OPENAPI_SHA256 = "8d44a5591b16321192e398606d50da6476636cf2d453244f00279a9f9c3fca58"
AAP_VERSION = "1.0.0"


def _timestamp_input(value: object) -> object:
    if isinstance(value, str) and not value.endswith("Z"):
        raise ValueError("AAP timestamps must end with Z")
    return value


def _utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("AAP timestamps must use UTC")
    return value


Timestamp = Annotated[AwareDatetime, BeforeValidator(_timestamp_input), AfterValidator(_utc)]
Duration = Annotated[str, Field(pattern=r"^[1-9][0-9]*(s|m|h)$")]
Status = Literal["pending", "approved", "denied", "expired", "cancelled"]
TerminalStatus = Literal["approved", "denied", "expired", "cancelled"]


class AAPModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    @model_validator(mode="before")
    @classmethod
    def no_nulls(cls, value: object) -> object:
        # Nullable is not part of AAP's response/request objects. Nested free-form
        # arguments/context may of course contain JSON null.
        if isinstance(value, dict) and any(v is None for k, v in value.items() if k in cls.model_fields):
            raise ValueError("Optional AAP properties must be absent, not null")
        return value

    def wire(self) -> dict[str, JsonValue]:
        return self.model_dump(mode="json", exclude_none=True)


class CreateApprovalRequest(AAPModel):
    tool: str = Field(min_length=1)
    arguments: dict[str, JsonValue]
    timeout: Duration
    server: str | None = Field(default=None, min_length=1)
    agent_reasoning: str | None = None
    context: dict[str, JsonValue] | None = None


class Decision(AAPModel):
    status: TerminalStatus
    decided_at: Timestamp
    note: str | None = None
    expires_at: Timestamp | None = None

    @model_validator(mode="after")
    def approval_window(self) -> Decision:
        if self.status == "approved":
            if self.expires_at is None or self.expires_at <= self.decided_at:
                raise ValueError("Approved AAP decisions require a later expires_at")
        elif self.expires_at is not None:
            raise ValueError("Only approved decisions may have expires_at")
        return self


class OutcomeReport(AAPModel):
    status: Literal["succeeded", "failed"]
    note: str | None = Field(default=None, min_length=1, max_length=1000)


class Outcome(OutcomeReport):
    reported_at: Timestamp


class Consumption(AAPModel):
    consumed_at: Timestamp
    outcome: Outcome | None = None


class ApprovalRequest(CreateApprovalRequest):
    id: UUID
    status: Status
    created_at: Timestamp
    deadline_at: Timestamp
    decision: Decision | None = None
    consumption: Consumption | None = None

    @model_validator(mode="after")
    def lifecycle(self) -> ApprovalRequest:
        if self.deadline_at <= self.created_at:
            raise ValueError("AAP review window must be positive")
        if self.status == "pending":
            if self.decision is not None or self.consumption is not None:
                raise ValueError("Pending request cannot have a decision or consumption")
        else:
            if self.decision is None or self.decision.status != self.status:
                raise ValueError("Terminal request must have a matching decision")
            if self.decision.decided_at < self.created_at:
                raise ValueError("Decision predates request")
        if self.consumption is not None:
            if self.status != "approved" or self.decision is None:
                raise ValueError("Only approved requests can be consumed")
            if not self.decision.decided_at <= self.consumption.consumed_at < self.decision.expires_at:
                raise ValueError("Consumption must occur during approved execution window")
        return self

    def submitted_fields(self) -> dict[str, JsonValue]:
        return {
            name: value for name, value in self.wire().items() if name in CreateApprovalRequest.model_fields
        }


class WebhookDelivery(AAPModel):
    type: Literal["webhook"] = "webhook"
    url: str = Field(pattern=r"^https://[^/?#@\s]+([/?][^#\s]*)?$")
    registration_id: UUID


class WebhookDeliveryInput(WebhookDelivery):
    signing_secret: SecretStr = Field(repr=False)


class ProvisionInstanceRequest(AAPModel):
    instance_name: str | None = Field(default=None, min_length=1)
    delivery: WebhookDeliveryInput | None = None


class UpdateInstanceRequest(BaseModel):
    """PATCH's one nullable field is deliberate: null delivery removes callbacks."""

    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)
    instance_name: str | None = Field(default=None, min_length=1)
    delivery: WebhookDeliveryInput | None = None

    @model_validator(mode="after")
    def nonempty_update(self) -> UpdateInstanceRequest:
        if not self.model_fields_set:
            raise ValueError("Instance update must contain at least one field")
        if "instance_name" in self.model_fields_set and self.instance_name is None:
            raise ValueError("Instance name cannot be null")
        return self

    def wire(self) -> dict[str, JsonValue]:
        return self.model_dump(mode="json", exclude_unset=True)


class Instance(AAPModel):
    id: UUID
    name: str = Field(min_length=1)
    delivery: WebhookDelivery | None = None


class IssuedCredential(AAPModel):
    token: SecretStr = Field(repr=False)
    expires_at: Timestamp | None = None


class ProvisionInstanceResponse(AAPModel):
    instance: Instance
    credential: IssuedCredential = Field(repr=False)


class RequestResolvedEvent(AAPModel):
    id: UUID
    type: Literal["request.resolved"]
    instance_id: UUID
    request_id: UUID
    created_at: Timestamp


class WebhookVerification(AAPModel):
    id: UUID
    type: Literal["webhook.verification"]
    registration_id: UUID
    instance_id: UUID
    created_at: Timestamp
    challenge: UUID


class AAPError(AAPModel):
    type: Literal[
        "invalid_request",
        "authentication",
        "authorization",
        "not_found",
        "conflict",
        "rate_limit",
        "dependency",
        "internal",
    ]
    code: str = Field(pattern=r"^[a-z][a-z0-9]*(_[a-z0-9]+)*$")
    message: str = Field(min_length=1)
    request_id: UUID
    param: str | None = Field(default=None, min_length=1)


class AAPErrorResponse(AAPModel):
    error: AAPError
