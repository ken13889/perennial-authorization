"""Transport-derived identities; authorization always reloads their current record."""

from __future__ import annotations

from typing import Literal

from continuum_authorization_contracts import Actor, Identifier, StrictModel
from pydantic import Field, field_serializer


class Principal(StrictModel):
    owner_id: Identifier = Field(description="Authenticated tenant identity.")
    principal_id: Identifier = Field(description="Authenticated principal identity.")
    role: Literal["application", "evaluation_trial", "observer", "service", "human"] = Field(
        description="Trusted purpose, not client-selected authority."
    )
    agent_id: Identifier | None = Field(default=None, description="Trusted agent identity when applicable.")
    scopes: frozenset[str] = Field(
        default_factory=frozenset,
        description="Transport scopes: submit, read, review, cancel, execute, admin.",
    )
    groups: frozenset[str] = Field(default_factory=frozenset, description="Trusted review group memberships.")
    disabled: bool = Field(default=False, description="Revocation state, checked on every operation.")

    @field_serializer("scopes", "groups", when_used="json")
    def sorted_authority(self, values: frozenset[str]) -> list[str]:
        return sorted(values)

    @property
    def actor(self) -> Actor:
        return Actor(
            owner_id=self.owner_id, principal_id=self.principal_id, role=self.role, agent_id=self.agent_id
        )


class ResourceGrant(StrictModel):
    grant_id: Identifier = Field(description="Stable administratively assigned grant identity.")
    principal_id: Identifier = Field(description="Principal receiving this exact grant.")
    operations: frozenset[str] = Field(
        description="Permitted operations, e.g. submit, execute, review, read."
    )
    action_kinds: frozenset[str] = Field(description="Exact registered action kinds, or explicit wildcard *.")
    target_ids: frozenset[str] = Field(description="Exact target identities, or explicit wildcard *.")
    environments: frozenset[str] = Field(
        description="Exact trusted target environments; no implicit production access."
    )
    project_ids: frozenset[str] = Field(
        default=frozenset({"*"}),
        description="Trusted host project identities, checked through resource registration.",
    )
    active: bool = Field(default=True, description="Current revocation switch.")

    @field_serializer(
        "operations", "action_kinds", "target_ids", "environments", "project_ids", when_used="json"
    )
    def sorted_grants(self, values: frozenset[str]) -> list[str]:
        return sorted(values)


class ResourceBinding(StrictModel):
    target_id: Identifier = Field(description="Exact trusted host resource identity.")
    target_environment: Identifier = Field(description="Exact resource namespace/environment.")
    project_id: Identifier = Field(
        description="Authoritative project membership; never inferred from proposed arguments."
    )
    resource_class: Identifier = Field(description="Trusted resource classification.")
    revision: Identifier = Field(description="Host resource binding revision.")
    enabled: bool = Field(default=True, description="Administrative access switch for this resource.")
