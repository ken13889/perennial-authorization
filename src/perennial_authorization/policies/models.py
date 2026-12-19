"""Trusted immutable policy definitions; never evaluate executable expressions."""

from __future__ import annotations

from typing import Literal

from perennial_authorization_contracts import Identifier, StrictModel
from pydantic import Field, JsonValue, field_serializer


class SchemaRegistration(StrictModel):
    action_kind: Identifier = Field(description="Exact operation registered by a trusted administrator.")
    version: Identifier = Field(description="Immutable argument schema version.")
    schema_document: dict[str, JsonValue] = Field(
        description="Object JSON Schema with local references, descriptions and forbidden extras."
    )
    description: str = Field(min_length=1, max_length=4000, description="Human-readable operation semantics.")


class Predicate(StrictModel):
    path: str = Field(
        min_length=1,
        max_length=256,
        pattern=r"^[A-Za-z0-9_./-]+$",
        description="Dot-separated payload field path.",
    )
    operator: Literal["eq", "in", "lte", "gte", "length_lte"] = Field(
        description="Bounded comparison operation."
    )
    value: JsonValue = Field(description="Comparison value; no executable expressions.")


class PolicyRule(StrictModel):
    rule_id: Identifier = Field(description="Stable identifier in this revision.")
    effect: Literal["deny", "allow", "review"] = Field(
        description="Matched policy outcome; explicit deny always takes precedence."
    )
    reason: str = Field(min_length=1, max_length=4000, description="Auditable policy explanation.")
    action_kinds: tuple[str, ...] = Field(
        default=("*",), max_length=100, description="Matched exact action kinds, or *."
    )
    roles: tuple[str, ...] = Field(
        default=("*",), max_length=20, description="Matched trusted purpose classifications."
    )
    environments: tuple[str, ...] = Field(
        default=("*",), max_length=100, description="Matched exact destination environments."
    )
    targets: tuple[str, ...] = Field(
        default=("*",), max_length=100, description="Matched exact destination resource IDs."
    )
    projects: tuple[str, ...] = Field(
        default=("*",), max_length=100, description="Matched trusted project IDs from resource registration."
    )
    resource_classes: tuple[str, ...] = Field(
        default=("*",), max_length=100, description="Matched trusted resource classes."
    )
    predicates: tuple[Predicate, ...] = Field(
        default=(), max_length=32, description="All declared argument bounds must match."
    )
    reviewer_group: str | None = Field(
        default=None, max_length=256, description="Required group for human review."
    )
    provider_id: str = Field(
        default="local",
        max_length=256,
        description="Trusted selected provider; clients cannot override policy routing.",
    )


class PolicyDefinition(StrictModel):
    revision: Identifier = Field(description="Immutable policy revision identifier.")
    rules: tuple[PolicyRule, ...] = Field(
        min_length=1, max_length=256, description="Ordered rules; matching denies precede every other result."
    )
    production_environments: frozenset[str] = Field(
        default=frozenset({"production", "prod"}),
        description="Environments requiring separate human approval for promotion.",
    )
    separate_requester_reviewer: bool = Field(
        default=True, description="Disallow approving one's own production action."
    )

    @field_serializer("production_environments", when_used="json")
    def sorted_environments(self, values: frozenset[str]) -> list[str]:
        return sorted(values)


class PolicyResult(StrictModel):
    effect: Literal["deny", "allow", "review"] = Field(description="Deterministic result.")
    reason: str = Field(description="Decision explanation.")
    reviewer_group: str | None = Field(default=None, description="Authorized reviewer group.")
    provider_id: str = Field(default="local", description="Selected provider.")
