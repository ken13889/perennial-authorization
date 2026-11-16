"""Safe errors suitable for transport; internal exceptions are never reflected."""

from __future__ import annotations


class AuthorizationError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int = 409,
        retryable: bool = False,
        operation_id: str | None = None,
    ):
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retryable = retryable
        self.operation_id = operation_id
        super().__init__(message)


DomainError = AuthorizationError


def forbidden(
    message: str = "The current identity is not permitted to perform this operation.",
) -> AuthorizationError:
    return AuthorizationError("forbidden", message, status_code=403)


def conflict(code: str, message: str) -> AuthorizationError:
    return AuthorizationError(code, message, status_code=409)
