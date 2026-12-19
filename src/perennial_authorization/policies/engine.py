"""Pure bounded policy evaluation and offline-only JSON Schema validation."""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from perennial_authorization_contracts import ActionEnvelope, canonical_bytes

from perennial_authorization.errors import AuthorizationError

from .models import PolicyDefinition, PolicyResult, Predicate


def validate_schema(schema: dict[str, Any]) -> None:
    if len(canonical_bytes(schema)) > 131072:
        raise AuthorizationError("invalid_schema", "Schema exceeds the 128 KiB limit.", status_code=422)
    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        raise AuthorizationError(
            "invalid_schema",
            "Action schema must be an object that forbids additional properties.",
            status_code=422,
        )

    def walk(node: Any, depth: int = 0) -> None:
        if depth > 64:
            raise AuthorizationError("invalid_schema", "Schema nesting is too deep.", status_code=422)
        if isinstance(node, dict):
            ref = node.get("$ref")
            if ref is not None:
                if not isinstance(ref, str) or not ref.startswith("#/"):
                    raise AuthorizationError(
                        "invalid_schema", "Only local JSON Pointer references are supported.", status_code=422
                    )
                target: Any = schema
                try:
                    for part in ref[2:].split("/"):
                        key = part.replace("~1", "/").replace("~0", "~")
                        target = target[int(key)] if isinstance(target, list) else target[key]
                except (KeyError, TypeError, ValueError, IndexError):
                    raise AuthorizationError(
                        "invalid_schema", "Schema contains an unresolved local reference.", status_code=422
                    ) from None
            if "$dynamicRef" in node or "$id" in node:
                raise AuthorizationError(
                    "invalid_schema",
                    "Dynamic or external schema identifiers are not supported.",
                    status_code=422,
                )
            if node.get("type") == "object" and node.get("additionalProperties") is not False:
                raise AuthorizationError(
                    "invalid_schema",
                    "Every object schema must forbid additional properties.",
                    status_code=422,
                )
            for prop in node.get("properties", {}).values():
                if (
                    not isinstance(prop, dict)
                    or not isinstance(prop.get("description"), str)
                    or not prop["description"].strip()
                ):
                    raise AuthorizationError(
                        "invalid_schema", "Every property needs a readable description.", status_code=422
                    )
            for val in node.values():
                walk(val, depth + 1)
        elif isinstance(node, list):
            for val in node:
                walk(val, depth + 1)

    walk(schema)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        raise AuthorizationError("invalid_schema", "Invalid JSON Schema.", status_code=422) from None


def validate_payload(schema: dict[str, Any], payload: dict[str, Any]) -> None:
    try:
        Draft202012Validator(schema).validate(payload)
    except (ValidationError, RecursionError):
        raise AuthorizationError(
            "invalid_payload", "Arguments do not match the registered schema.", status_code=422
        ) from None


def _match(value: str, choices: tuple[str, ...]) -> bool:
    return "*" in choices or value in choices


def _predicate(predicate: Predicate, payload: dict[str, Any]) -> bool:
    value: Any = payload
    for key in predicate.path.split("."):
        if not isinstance(value, dict) or key not in value:
            return False
        value = value[key]
    other = predicate.value
    if predicate.operator == "eq":
        return type(value) is type(other) and value == other
    if predicate.operator == "in":
        return isinstance(other, list) and any(type(value) is type(item) and value == item for item in other)
    if predicate.operator == "length_lte":
        return isinstance(value, (str, list, dict)) and type(other) is int and len(value) <= other
    if type(value) not in (int, float) or type(other) not in (int, float):
        return False
    return value <= other if predicate.operator == "lte" else value >= other


def evaluate(
    policy: PolicyDefinition,
    action: ActionEnvelope,
    *,
    project_id: str | None = None,
    resource_class: str | None = None,
) -> PolicyResult:
    matches = [
        rule
        for rule in policy.rules
        if (
            _match(action.action_kind, rule.action_kinds)
            and _match(action.actor.role, rule.roles)
            and _match(action.target_environment, rule.environments)
            and _match(action.target_id, rule.targets)
            and ("*" in rule.projects or project_id is not None and project_id in rule.projects)
            and (
                "*" in rule.resource_classes
                or resource_class is not None
                and resource_class in rule.resource_classes
            )
            and all(_predicate(predicate, action.payload) for predicate in rule.predicates)
        )
    ]
    matched = next((rule for rule in matches if rule.effect == "deny"), matches[0] if matches else None)
    if matched is None:
        return PolicyResult(effect="deny", reason="No current policy rule permits this action.")
    # Production activation is a distinct human review boundary even if test rules are broad.
    effect = matched.effect
    reason = matched.reason
    if (
        effect == "allow"
        and action.action_kind == "candidate.promote"
        and action.target_environment in policy.production_environments
    ):
        effect = "review"
        reason = "Production promotion requires explicit review. " + reason
    return PolicyResult(
        effect=effect, reason=reason, reviewer_group=matched.reviewer_group, provider_id=matched.provider_id
    )
