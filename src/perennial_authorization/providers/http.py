"""Bounded authenticated HTTP transport for the pinned official AAP operations."""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TypeVar
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import SecretStr, ValidationError

from .errors import ProviderError
from .models import (
    AAPErrorResponse,
    AAPModel,
    ApprovalRequest,
    CreateApprovalRequest,
    Instance,
    OutcomeReport,
    ProvisionInstanceRequest,
    ProvisionInstanceResponse,
    UpdateInstanceRequest,
)

ModelT = TypeVar("ModelT", bound=AAPModel)


def retry_after_seconds(value: str | None, now: datetime) -> float | None:
    if value is None:
        return None
    try:
        seconds = float(value) if value.isdecimal() else (parsedate_to_datetime(value) - now).total_seconds()
        return max(0.0, min(seconds, 86400.0))
    except (ValueError, TypeError, OverflowError):
        return None


class AAPClient:
    """Does not retry mutations automatically; the durable journal owns retries.

    ``base_url`` is trusted administrator configuration, never an action argument.
    TLS is mandatory unless ``allow_insecure`` explicitly selects a disposable
    development provider. Redirects and environment proxy discovery are disabled.
    """

    def __init__(
        self,
        base_url: str,
        credential: SecretStr | str,
        *,
        allow_insecure: bool = False,
        client: httpx.AsyncClient | None = None,
        timeout: float = 10.0,
        max_response_bytes: int = 2_000_000,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in ({"https", "http"} if allow_insecure else {"https"})
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "AAP requires a configured HTTPS base URL without credentials, query or fragment"
            )
        if not 0 < timeout <= 30 or max_response_bytes < 1024:
            raise ValueError("Invalid AAP transport bounds")
        self.base_url = base_url.rstrip("/")
        self._credential = credential if isinstance(credential, SecretStr) else SecretStr(credential)
        if not self._credential.get_secret_value():
            raise ValueError("AAP instance credential is required")
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self._owns_client = client is None
        self.client = client or httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        result_type: type[ModelT] | None,
        *,
        body: dict | None = None,
        key: str | None = None,
        credential: SecretStr | None = None,
    ) -> ModelT | None:
        headers = {
            "Authorization": f"Bearer {(credential or self._credential).get_secret_value()}",
            "Accept": "application/json",
        }
        if key is not None:
            if not key or len(key) > 512 or any(ord(c) < 32 for c in key):
                raise ValueError("Invalid stable AAP idempotency key")
            headers["Idempotency-Key"] = key
        try:
            async with self.client.stream(
                method,
                self.base_url + path,
                headers=headers,
                json=body,
                timeout=self.timeout,
                follow_redirects=False,
            ) as response:
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > self.max_response_bytes:
                        raise ProviderError(
                            "provider_response_too_large",
                            "AAP response exceeded the configured limit",
                            status=502,
                        )
                    chunks.append(chunk)
                data = b"".join(chunks)
                if not 200 <= response.status_code < 300:
                    remote_code = "provider_http_error"
                    try:
                        remote_code = AAPErrorResponse.model_validate_json(data).error.code
                    except ValidationError:
                        pass
                    retryable = response.status_code == 429 or response.status_code >= 500
                    status = (
                        response.status_code
                        if response.status_code in {401, 403, 404, 409, 422, 429}
                        else 502
                    )
                    raise ProviderError(
                        remote_code,
                        "AAP rejected the authenticated operation",
                        status=status,
                        retryable=retryable,
                        retry_after=retry_after_seconds(
                            response.headers.get("Retry-After"), datetime.now(UTC)
                        ),
                    )
                if result_type is None:
                    return None
                try:
                    return result_type.model_validate_json(data)
                except ValidationError:
                    raise ProviderError(
                        "provider_contract_error",
                        "AAP response violated the pinned protocol contract",
                        status=502,
                    ) from None
        except httpx.HTTPError:
            raise ProviderError(
                "provider_unavailable",
                "AAP transport unavailable; reconcile the same stable attempt",
                status=503,
                retryable=True,
            ) from None

    async def create(self, body: CreateApprovalRequest, key: str) -> ApprovalRequest:
        return await self._request("POST", "/v1/requests", ApprovalRequest, body=body.wire(), key=key)

    async def fetch(self, request_id: UUID | str) -> ApprovalRequest:
        return await self._request("GET", f"/v1/requests/{UUID(str(request_id))}", ApprovalRequest)

    async def cancel(self, request_id: UUID | str) -> ApprovalRequest:
        # Official OpenAPI uses DELETE, despite one handoff prose example saying POST /cancel.
        result = await self._request("DELETE", f"/v1/requests/{UUID(str(request_id))}", ApprovalRequest)
        if result.status != "cancelled":
            raise ProviderError(
                "provider_contract_error", "AAP cancellation did not return cancelled state", status=502
            )
        return result

    async def consume(self, request_id: UUID | str, key: str) -> ApprovalRequest:
        # ``json=None`` means no JSON payload; the official request body is empty.
        result = await self._request(
            "POST", f"/v1/requests/{UUID(str(request_id))}/consume", ApprovalRequest, key=key
        )
        if result.consumption is None or result.status != "approved":
            raise ProviderError("provider_contract_error", "AAP did not return consumption proof", status=502)
        return result

    async def outcome(self, request_id: UUID | str, report: OutcomeReport) -> ApprovalRequest:
        result = await self._request(
            "POST", f"/v1/requests/{UUID(str(request_id))}/outcome", ApprovalRequest, body=report.wire()
        )
        if result.consumption is None or result.consumption.outcome is None:
            raise ProviderError(
                "provider_contract_error", "AAP outcome response omitted its retained report", status=502
            )
        actual = result.consumption.outcome
        if actual.status != report.status or actual.note != report.note:
            raise ProviderError(
                "provider_contract_error", "AAP outcome response differs from the exact report", status=502
            )
        return result

    async def provision(
        self, request: ProvisionInstanceRequest, key: str, *, provisioner_token: SecretStr
    ) -> ProvisionInstanceResponse:
        if provisioner_token.get_secret_value() == self._credential.get_secret_value():
            raise ValueError("Provisioning requires a separate provisioner credential")
        body = request.wire()
        if request.delivery is not None:
            from .webhooks import decode_signing_secret

            decode_signing_secret(request.delivery.signing_secret)
            body["delivery"]["signing_secret"] = request.delivery.signing_secret.get_secret_value()
        return await self._request(
            "POST",
            "/v1/instances",
            ProvisionInstanceResponse,
            body=body,
            key=key,
            credential=provisioner_token,
        )

    async def update_instance(
        self,
        instance_id: UUID | str,
        update: UpdateInstanceRequest,
        key: str,
        *,
        provisioner_token: SecretStr,
    ) -> Instance:
        if provisioner_token.get_secret_value() == self._credential.get_secret_value():
            raise ValueError("Instance management requires a separate provisioner credential")
        body = update.wire()
        if update.delivery is not None:
            from .webhooks import decode_signing_secret

            decode_signing_secret(update.delivery.signing_secret)
            body["delivery"]["signing_secret"] = update.delivery.signing_secret.get_secret_value()
        return await self._request(
            "PATCH",
            f"/v1/instances/{UUID(str(instance_id))}",
            Instance,
            body=body,
            key=key,
            credential=provisioner_token,
        )

    async def get_instance(self, instance_id: UUID | str, *, provisioner_token: SecretStr) -> Instance:
        if provisioner_token.get_secret_value() == self._credential.get_secret_value():
            raise ValueError("Instance management requires a separate provisioner credential")
        return await self._request(
            "GET", f"/v1/instances/{UUID(str(instance_id))}", Instance, credential=provisioner_token
        )

    async def retire_instance(self, instance_id: UUID | str, *, provisioner_token: SecretStr) -> None:
        if provisioner_token.get_secret_value() == self._credential.get_secret_value():
            raise ValueError("Instance management requires a separate provisioner credential")
        await self._request(
            "DELETE", f"/v1/instances/{UUID(str(instance_id))}", None, credential=provisioner_token
        )
