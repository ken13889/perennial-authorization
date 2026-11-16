"""Trusted host boundary. An approval never creates access to target resources."""

from __future__ import annotations

from hashlib import sha256
from typing import Protocol

from continuum_authorization_contracts import ActionEnvelope

from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal


class HostChecks(Protocol):
    async def current_revision(self, action: ActionEnvelope) -> str | None: ...
    async def verify_evidence(self, action: ActionEnvelope) -> None: ...
    async def pin_evidence(self, action: ActionEnvelope) -> None: ...
    async def release_evidence(self, action: ActionEnvelope) -> None:
        """Idempotently release and persist an action-key tombstone rejecting stale pins."""
        ...

    async def check_permission(
        self, principal: Principal, action: ActionEnvelope, operation: str
    ) -> None: ...


class RejectingHost:
    async def current_revision(self, action: ActionEnvelope) -> str | None:
        raise AuthorizationError(
            "host_unconfigured", "No trusted target revision backend is configured.", status_code=503
        )

    async def verify_evidence(self, action: ActionEnvelope) -> None:
        if action.evidence:
            raise AuthorizationError(
                "evidence_unverified", "No trusted evidence backend is configured.", status_code=503
            )

    async def pin_evidence(self, action: ActionEnvelope) -> None:
        await self.verify_evidence(action)

    async def release_evidence(self, action: ActionEnvelope) -> None:
        if action.evidence:
            raise AuthorizationError(
                "evidence_unverified", "No trusted evidence retention backend is configured.", status_code=503
            )

    async def check_permission(self, principal: Principal, action: ActionEnvelope, operation: str) -> None:
        raise AuthorizationError(
            "host_unconfigured", "No trusted execution permission backend is configured.", status_code=503
        )


class MemoryHost:
    """Explicit disposable test host with exact bytes and a retention pin ledger.

    It is intentionally unsuitable for production and is never an outage fallback.
    Resource grants are still enforced by AuthorizationService.
    """

    def __init__(self, *, test_mode: bool, revisions: dict[tuple[str, str, str], str | None] | None = None):
        if not test_mode:
            raise ValueError("MemoryHost requires explicit test_mode=True.")
        self.revisions = revisions or {}
        self.artifacts: dict[tuple[str, str], bytes] = {}
        self.pins: set[tuple[str, str, str]] = set()
        self.released: set[tuple[str, str]] = set()
        self.revoked: set[tuple[str, str]] = set()

    async def current_revision(self, action: ActionEnvelope) -> str | None:
        key = (action.actor.owner_id, action.target_environment, action.target_id)
        if key not in self.revisions:
            raise AuthorizationError(
                "target_unknown", "Target is not registered with the trusted host.", status_code=409
            )
        return self.revisions[key]

    async def verify_evidence(self, action: ActionEnvelope) -> None:
        for ref in action.evidence:
            body = self.artifacts.get((action.actor.owner_id, ref.artifact_id))
            if body is None or len(body) != ref.byte_size or sha256(body).hexdigest() != ref.sha256:
                raise AuthorizationError(
                    "evidence_gap", "Required exact evidence is unavailable or changed.", status_code=409
                )

    async def pin_evidence(self, action: ActionEnvelope) -> None:
        if (action.actor.owner_id, action.request_id) in self.released:
            raise AuthorizationError(
                "evidence_released", "A released action cannot reacquire evidence pins.", status_code=409
            )
        await self.verify_evidence(action)
        if (action.actor.owner_id, action.request_id) in self.released:
            raise AuthorizationError(
                "evidence_released", "A released action cannot reacquire evidence pins.", status_code=409
            )
        for ref in action.evidence:
            self.pins.add((action.actor.owner_id, action.request_id, ref.artifact_id))

    async def release_evidence(self, action: ActionEnvelope) -> None:
        self.released.add((action.actor.owner_id, action.request_id))
        self.pins = {pin for pin in self.pins if pin[:2] != (action.actor.owner_id, action.request_id)}

    async def check_permission(self, principal: Principal, action: ActionEnvelope, operation: str) -> None:
        if (principal.owner_id, principal.principal_id) in self.revoked:
            raise AuthorizationError(
                "permission_revoked", "The host revoked this principal.", status_code=403
            )

    async def read_evidence(self, principal, action, artifact, *, max_bytes):
        await self.check_permission(principal, action, "read")
        await self.verify_evidence(action)
        body = self.artifacts.get((action.actor.owner_id, artifact.artifact_id))
        if body is None or len(body) > max_bytes:
            raise AuthorizationError(
                "evidence_unavailable", "Exact bounded evidence is unavailable.", status_code=409
            )
        return body

    def remove_artifact(self, owner_id: str, artifact_id: str) -> None:
        if any(owner == owner_id and artifact == artifact_id for owner, _, artifact in self.pins):
            raise AuthorizationError(
                "artifact_pinned", "Pending or retained action evidence cannot be removed.", status_code=409
            )
        self.artifacts.pop((owner_id, artifact_id), None)
