"""Safe provider errors; remote response text and credentials are never exposed."""

from __future__ import annotations


class ProviderError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 422,
        retryable: bool = False,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.retryable = retryable
        self.retry_after = retry_after


class ProviderConflict(ProviderError):
    def __init__(self, message: str = "Provider action or execution binding conflicts") -> None:
        super().__init__("provider_conflict", message, status=409)


class UnsupportedCapability(ProviderError):
    def __init__(self) -> None:
        super().__init__("unsupported_capability", "AAP requires an explicitly finite review deadline")
