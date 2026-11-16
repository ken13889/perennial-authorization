"""Hashed, revocable credentials resolved against current server-owned principals."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime
from typing import Literal, Protocol
from uuid import uuid4

from sqlalchemy import select

from continuum_authorization.errors import AuthorizationError
from continuum_authorization.identity import Principal

CredentialKind = Literal["service", "executor", "reviewer", "admin"]
KIND_SCOPES: dict[str, frozenset[str]] = {
    "service": frozenset({"submit", "read", "cancel"}),
    "executor": frozenset({"execute", "read"}),
    "reviewer": frozenset({"review", "read"}),
    "admin": frozenset({"admin", "submit", "read", "review", "cancel", "execute"}),
}


def unauthenticated() -> AuthorizationError:
    return AuthorizationError("unauthenticated", "A valid bearer credential is required.", status_code=401)


class IdentityBackend(Protocol):
    async def authenticate(self, token: str) -> Principal: ...


class DatabaseTokenBackend:
    """API keys have >=256 bits of entropy; only SHA-256 digests are retained.

    Deploy behind TLS. The database is authoritative for key and principal revocation.
    An OIDC adapter can implement IdentityBackend without changing transport or policy.
    """

    def __init__(self, service):
        self.service = service

    async def authenticate(self, token: str) -> Principal:
        from continuum_authorization.persistence.models import ApiCredential

        if not 32 <= len(token) <= 4096:
            raise unauthenticated()
        digest = hashlib.sha256(token.encode()).hexdigest()
        async with self.service.database.sessions() as session:
            row = await session.scalar(select(ApiCredential).where(ApiCredential.token_sha256 == digest))
            if row is None or row.revoked or row.kind not in KIND_SCOPES:
                raise unauthenticated()
            expiry = row.expires_at
            if expiry is not None and expiry.replace(tzinfo=expiry.tzinfo or UTC) <= datetime.now(UTC):
                raise unauthenticated()
            owner_id, principal_id, kind = row.owner_id, row.principal_id, row.kind
        try:
            principal = await self.service.principal(owner_id, principal_id)
        except AuthorizationError:
            raise unauthenticated() from None
        if principal.disabled:
            raise unauthenticated()
        return principal.model_copy(update={"scopes": principal.scopes & KIND_SCOPES[kind]})

    async def issue(
        self,
        administrator: Principal,
        principal_id: str,
        kind: CredentialKind,
        *,
        expires_at: datetime | None = None,
    ) -> tuple[str, str]:
        from continuum_authorization.persistence.models import ApiCredential, AuditLog, PrincipalRecord

        if kind not in KIND_SCOPES:
            raise AuthorizationError(
                "invalid_credential_kind", "Unknown credential scope kind.", status_code=422
            )
        if expires_at is not None and expires_at <= datetime.now(UTC):
            raise AuthorizationError(
                "invalid_expiry", "Credential expiration must be in the future.", status_code=422
            )
        key_id = "key_" + secrets.token_hex(12)
        token = f"ca_{key_id}.{secrets.token_urlsafe(48)}"
        async with self.service.database.transaction(administrator.owner_id) as session:
            stored = await session.get(PrincipalRecord, (administrator.owner_id, administrator.principal_id))
            current = Principal.model_validate(stored.body) if stored else None
            if (
                current is None
                or stored.disabled
                or current.disabled
                or current.actor != administrator.actor
                or "admin" not in administrator.scopes
                or "admin" not in current.scopes
            ):
                raise AuthorizationError(
                    "forbidden", "Current administrator scope is required.", status_code=403
                )
            target = await session.get(PrincipalRecord, (administrator.owner_id, principal_id))
            if target is None or target.disabled or Principal.model_validate(target.body).disabled:
                raise AuthorizationError(
                    "principal_disabled",
                    "The selected principal is unavailable or disabled.",
                    status_code=409,
                )
            session.add(
                ApiCredential(
                    key_id=key_id,
                    token_sha256=hashlib.sha256(token.encode()).hexdigest(),
                    owner_id=administrator.owner_id,
                    principal_id=principal_id,
                    kind=kind,
                    revoked=False,
                    created_at=datetime.now(UTC),
                    expires_at=expires_at,
                )
            )
            session.add(
                AuditLog(
                    id="audit:" + uuid4().hex,
                    owner_id=administrator.owner_id,
                    principal_id=administrator.principal_id,
                    request_id=None,
                    event="credential.issued",
                    details={"key_id": key_id, "principal_id": principal_id, "kind": kind},
                    created_at=datetime.now(UTC),
                )
            )
        return key_id, token

    async def revoke(self, administrator: Principal, key_id: str) -> None:
        from continuum_authorization.persistence.models import ApiCredential, AuditLog, PrincipalRecord

        async with self.service.database.transaction(administrator.owner_id) as session:
            stored = await session.get(PrincipalRecord, (administrator.owner_id, administrator.principal_id))
            current = Principal.model_validate(stored.body) if stored else None
            if (
                current is None
                or stored.disabled
                or current.disabled
                or current.actor != administrator.actor
                or "admin" not in administrator.scopes
                or "admin" not in current.scopes
            ):
                raise AuthorizationError(
                    "forbidden", "Current administrator scope is required.", status_code=403
                )
            row = await session.scalar(
                select(ApiCredential)
                .where(
                    ApiCredential.key_id == key_id,
                    ApiCredential.owner_id == administrator.owner_id,
                )
                .with_for_update()
            )
            if row is None:
                raise AuthorizationError("not_found", "Credential not found.", status_code=404)
            row.revoked = True
            session.add(
                AuditLog(
                    id="audit:" + uuid4().hex,
                    owner_id=administrator.owner_id,
                    principal_id=administrator.principal_id,
                    request_id=None,
                    event="credential.revoked",
                    details={"key_id": key_id},
                    created_at=datetime.now(UTC),
                )
            )


class DevelopmentTokenBackend:
    """Explicit test/development-only adapter; never a failure fallback."""

    def __init__(self, service, tokens: dict[str, tuple[str, str]], *, environment: str):
        if environment not in {"development", "test"}:
            raise ValueError("Development credentials are forbidden in production")
        self.service = service
        self._tokens = {hashlib.sha256(k.encode()).digest(): v for k, v in tokens.items()}

    async def authenticate(self, token: str) -> Principal:
        lookup = hashlib.sha256(token.encode()).digest()
        identity = next(
            (value for key, value in self._tokens.items() if secrets.compare_digest(key, lookup)), None
        )
        if identity is None:
            raise unauthenticated()
        try:
            principal = await self.service.principal(*identity)
        except AuthorizationError:
            raise unauthenticated() from None
        if principal.disabled:
            raise unauthenticated()
        return principal
