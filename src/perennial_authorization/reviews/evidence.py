"""Authenticated, digest-verified textual evidence for reviewer inspection."""

from __future__ import annotations

import hashlib
from typing import Protocol

from perennial_authorization_contracts import ActionEnvelope, ArtifactRef, StrictModel
from pydantic import Field

from perennial_authorization.errors import AuthorizationError
from perennial_authorization.identity import Principal


class EvidenceReader(Protocol):
    async def read_evidence(
        self, principal: Principal, action: ActionEnvelope, artifact: ArtifactRef, *, max_bytes: int
    ) -> bytes:
        """Authorize this principal and return the exact pinned bytes within the limit."""
        ...


class EvidenceContent(StrictModel):
    artifact: ArtifactRef = Field(description="Exact artifact identity, digest, media type and byte length.")
    content_utf8: str = Field(description="Verified UTF-8 evidence; render only as text, never as HTML.")


async def read_text_evidence(
    service, principal: Principal, request_id: str, artifact_id: str, *, max_bytes: int = 1_048_576
) -> EvidenceContent:
    detail = await service.detail(principal, request_id)
    reference = next((ref for ref in detail.action.evidence if ref.artifact_id == artifact_id), None)
    if reference is None:
        raise AuthorizationError("not_found", "Evidence is not bound to this action.", status_code=404)
    if reference.byte_size > max_bytes:
        raise AuthorizationError(
            "evidence_too_large",
            "Inspect this artifact through the configured authorized host; inline review is bounded to 1 MiB.",
            status_code=422,
        )
    reader = getattr(service.host, "read_evidence", None)
    if reader is None:
        raise AuthorizationError(
            "evidence_reader_unavailable",
            "The trusted host has no authenticated evidence reader configured.",
            status_code=503,
        )
    try:
        body = await reader(principal, detail.action, reference, max_bytes=max_bytes)
    except AuthorizationError:
        raise
    except Exception:
        raise AuthorizationError(
            "evidence_unavailable",
            "The exact evidence could not be read safely.",
            status_code=503,
            retryable=True,
        ) from None
    if (
        not isinstance(body, bytes)
        or len(body) != reference.byte_size
        or hashlib.sha256(body).hexdigest() != reference.sha256
    ):
        raise AuthorizationError(
            "evidence_gap", "The returned evidence differs from the pinned digest or size.", status_code=409
        )
    try:
        content = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise AuthorizationError(
            "evidence_not_text",
            "Inspect binary evidence through the configured authorized host.",
            status_code=422,
        ) from None
    await service.detail(principal, request_id)
    return EvidenceContent(artifact=reference, content_utf8=content)
