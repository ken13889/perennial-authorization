"""Trusted secret-reference resolver; no credential is accepted from an action."""

from __future__ import annotations

import os
import re

from pydantic import SecretStr

from perennial_authorization.providers.errors import ProviderError


class EnvironmentSecrets:
    """Map explicit env:AUTH_SECRET_* references to externally injected secrets."""

    async def resolve(self, reference: str) -> SecretStr:
        if not re.fullmatch(r"env:AUTH_SECRET_[A-Z0-9_]{1,128}", reference):
            raise ProviderError(
                "secret_reference_invalid", "Use a configured AUTH_SECRET environment reference.", status=503
            )
        value = os.environ.get(reference.removeprefix("env:"))
        if not value:
            raise ProviderError(
                "secret_unavailable", "A configured secret reference is unavailable.", status=503
            )
        return SecretStr(value)
