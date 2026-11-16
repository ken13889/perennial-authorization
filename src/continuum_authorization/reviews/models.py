from __future__ import annotations

from continuum_authorization_contracts import ActionEnvelope, ActionReceipt, ApprovalDecision, StrictModel
from pydantic import Field, JsonValue


class ActionDetail(StrictModel):
    action: ActionEnvelope = Field(description="Exact canonical action underlying the displayed preview.")
    receipt: ActionReceipt = Field(description="Current review and execution state.")
    policy_reason: str = Field(description="Deterministic policy explanation.")
    provider_id: str = Field(description="Immutably selected provider.")
    evidence_pins: list[dict[str, JsonValue]] = Field(
        description="Retention state for every exact evidence reference."
    )
    hold: dict[str, JsonValue] | None = Field(default=None, description="Independent current execution hold.")
    resource_binding: dict[str, JsonValue] | None = Field(
        default=None, description="Trusted project/resource identity retained at submission."
    )


class DecisionPage(StrictModel):
    decisions: list[ApprovalDecision] = Field(
        description="Owner-scoped immutable terminal decisions in commit order."
    )
    next_cursor: str | None = Field(
        description="Opaque authenticated owner/epoch cursor; poll after this value."
    )
