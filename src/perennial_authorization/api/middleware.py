"""Bounded request intake and same-origin browser mutations."""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import unquote, urlsplit


class SecurityMiddleware:
    def __init__(self, app, *, max_body_bytes: int, public_base_url: str, timeout_seconds: float = 10):
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.timeout_seconds = timeout_seconds
        origin = urlsplit(public_base_url)
        self.origin = f"{origin.scheme}://{origin.netloc}"

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def tracked_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            async with asyncio.timeout(self.timeout_seconds):
                await self._http(scope, receive, tracked_send)
        except TimeoutError:
            if started:
                raise
            await send(
                {
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": json.dumps(
                        {
                            "code": "request_timeout",
                            "message": "The operation exceeded its bounded HTTP deadline. Reconcile using the same request identity.",
                            "operation_id": None,
                            "retryable": True,
                        }
                    ).encode(),
                }
            )

    async def _http(self, scope, receive, send):
        # Preserve encoded identifier slashes while the router matches literal
        # endpoint suffixes. The typed path parameter decodes exactly once.
        raw_path = scope.get("raw_path", b"").decode("ascii", errors="strict")
        if "%2f" in raw_path.lower():
            routing_path = re.sub("%2f", "%252F", raw_path, flags=re.IGNORECASE)
            scope = {**scope, "path": unquote(routing_path)}
        headers = {k.lower(): v for k, v in scope["headers"]}

        async def reject(status, code, message):
            body = json.dumps(
                {"code": code, "message": message, "operation_id": None, "retryable": False}
            ).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})

        sensitive = {b"authorization", b"idempotency-key", b"origin", b"content-length"}
        names = [name.lower() for name, _ in scope["headers"]]
        if any(names.count(name) > 1 for name in sensitive):
            return await reject(
                400, "ambiguous_headers", "Repeated security-sensitive headers are not accepted."
            )

        if scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = headers.get(b"origin")
            if origin is not None and origin.decode("latin1") != self.origin:
                return await reject(403, "origin_forbidden", "Cross-origin mutations are not accepted.")
        size = 0
        messages = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            size += len(message.get("body", b""))
            if size > self.max_body_bytes:
                return await reject(413, "body_too_large", "The request body exceeds the configured limit.")
            messages.append(message)
            if not message.get("more_body", False):
                break

        async def replay():
            if messages:
                return messages.pop(0)
            return await receive()

        async def secure_send(message):
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                response_headers.extend(
                    [
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"x-frame-options", b"DENY"),
                        (
                            b"content-security-policy",
                            b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                        ),
                    ]
                )
                message = {**message, "headers": response_headers}
            await send(message)

        await self.app(scope, replay, secure_send)
