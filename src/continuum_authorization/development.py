"""Explicit disposable demonstration setup; never imported as a production fallback."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
from pathlib import Path

from continuum_authorization_contracts import (
    ActionEnvelope,
    ArtifactRef,
    RunLink,
    canonical_bytes,
    content_digest,
)

from continuum_authorization.api.auth import DatabaseTokenBackend
from continuum_authorization.claims.host import MemoryHost
from continuum_authorization.config import Settings
from continuum_authorization.identity import Principal, ResourceGrant
from continuum_authorization.policies.models import PolicyDefinition, PolicyRule, SchemaRegistration

DEMO_OWNER = "owner_demo"


class DevelopmentHost(MemoryHost):
    """Reloads the disposable local target and evidence for process-restart demos."""

    def __init__(self, directory: Path):
        if os.environ.get("AUTH_ENVIRONMENT") not in {"development", "test"}:
            raise ValueError("DevelopmentHost is forbidden outside explicit development/test mode")
        self.directory = directory.resolve()
        super().__init__(test_mode=True)
        self._reload()

    def _reload(self):
        body = json.loads((self.directory / "host.json").read_text())
        self.revisions = {(DEMO_OWNER, "test_demo", "demo_service"): body["target_revision"]}
        self.artifacts = {(DEMO_OWNER, "artifact_demo"): (self.directory / "evidence.json").read_bytes()}
        self.revoked = {(DEMO_OWNER, value) for value in body.get("revoked", [])}

    async def current_revision(self, action):
        self._reload()
        return await super().current_revision(action)

    async def verify_evidence(self, action):
        self._reload()
        await super().verify_evidence(action)

    async def check_permission(self, principal, action, operation):
        self._reload()
        await super().check_permission(principal, action, operation)


def host_factory() -> DevelopmentHost:
    directory = os.environ.get("AUTH_DEMO_DIRECTORY")
    if not directory:
        raise ValueError("AUTH_DEMO_DIRECTORY is required for the disposable host")
    return DevelopmentHost(Path(directory))


async def initialize_demo(directory: Path) -> dict[str, str]:
    from continuum_authorization.persistence.database import Database
    from continuum_authorization.service import AuthorizationService

    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError("The demonstration directory must be empty; existing durable data is preserved")
    directory.chmod(0o700)
    database_url = f"sqlite+aiosqlite:///{directory / 'authorization.db'}"
    cursor_secret = secrets.token_urlsafe(48)
    settings = Settings(
        environment="development",
        database_url=database_url,
        cursor_secret=cursor_secret,
        host_factory="continuum_authorization.development:host_factory",
    )
    evidence = canonical_bytes(
        {
            "suite": "disposable_demo",
            "passed": True,
            "candidate": "demo_release_2",
            "diff": "demo_release_1 -> demo_release_2",
        }
    )
    (directory / "evidence.json").write_bytes(evidence)
    (directory / "host.json").write_text(
        json.dumps({"target_revision": "demo_release_1", "revoked": []}, indent=2)
    )
    host = MemoryHost(test_mode=True, revisions={(DEMO_OWNER, "test_demo", "demo_service"): "demo_release_1"})
    host.artifacts[(DEMO_OWNER, "artifact_demo")] = evidence
    database = Database(database_url, allow_sqlite=True)
    await database.migrate()
    service = AuthorizationService(database, host=host, cursor_secret=cursor_secret.encode())
    principals = {
        "admin": Principal(
            owner_id=DEMO_OWNER, principal_id="admin_demo", role="service", scopes={"admin", "read"}
        ),
        "requester": Principal(
            owner_id=DEMO_OWNER,
            principal_id="observer_demo",
            role="observer",
            agent_id="observer_1",
            scopes={"submit", "read", "cancel"},
        ),
        "reviewer": Principal(
            owner_id=DEMO_OWNER,
            principal_id="human_demo",
            role="human",
            scopes={"read", "review"},
            groups={"release_reviewers"},
        ),
        "executor": Principal(
            owner_id=DEMO_OWNER, principal_id="executor_demo", role="service", scopes={"read", "execute"}
        ),
    }
    administrator = principals["admin"]
    await service.bootstrap_principal(administrator)
    for name, principal in principals.items():
        if name != "admin":
            await service.register_principal(administrator, principal)
            await service.set_grant(
                administrator,
                ResourceGrant(
                    grant_id=f"grant_{name}",
                    principal_id=principal.principal_id,
                    operations=principal.scopes,
                    action_kinds={"candidate.promote"},
                    target_ids={"demo_service"},
                    environments={"test_demo"},
                ),
            )
    await service.set_reviewer_group(
        administrator, "release_reviewers", [principals["reviewer"].principal_id]
    )
    schema_digest = await service.register_schema(
        administrator,
        SchemaRegistration(
            action_kind="candidate.promote",
            version="1",
            description="Activate the exact demo release in the disposable target.",
            schema_document={
                "type": "object",
                "description": "Exact release activation arguments.",
                "properties": {
                    "release": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Immutable release identifier.",
                    }
                },
                "required": ["release"],
                "additionalProperties": False,
            },
        ),
    )
    await service.register_policy(
        administrator,
        PolicyDefinition(
            revision="policy_demo",
            rules=(
                PolicyRule(
                    rule_id="review_release",
                    effect="review",
                    action_kinds=("candidate.promote",),
                    environments=("test_demo",),
                    targets=("demo_service",),
                    reviewer_group="release_reviewers",
                    reason="A separate reviewer must inspect the exact candidate and evidence.",
                ),
            ),
        ),
    )
    action = ActionEnvelope(
        request_id="approval_demo",
        action_kind="candidate.promote",
        actor=principals["requester"].actor,
        run=RunLink(environment_id="disposable_demo"),
        target_id="demo_service",
        target_environment="test_demo",
        expected_target_revision="demo_release_1",
        payload={"release": "demo_release_2"},
        payload_schema_sha256=schema_digest,
        candidate_sha256=content_digest({"release": "demo_release_2"}),
        evidence=(
            ArtifactRef(
                artifact_id="artifact_demo",
                sha256=hashlib.sha256(evidence).hexdigest(),
                media_type="application/json",
                byte_size=len(evidence),
            ),
        ),
        policy_revision="policy_demo",
    )
    (directory / "action.json").write_text(action.model_dump_json(indent=2))
    backend = DatabaseTokenBackend(service)
    credentials = {}
    for name, principal in principals.items():
        _, token = await backend.issue(
            administrator, principal.principal_id, "service" if name == "requester" else name
        )
        credentials[name] = token
    private_file = directory / "credentials.json"
    private_file.write_text(json.dumps(credentials, indent=2) + "\n")
    private_file.chmod(0o600)
    variables = {
        "AUTH_ENVIRONMENT": "development",
        "AUTH_DATABASE_URL": database_url,
        "AUTH_CURSOR_SECRET": cursor_secret,
        "AUTH_PUBLIC_BASE_URL": settings.public_base_url,
        "AUTH_HOST_FACTORY": settings.host_factory,
        "AUTH_DEMO_DIRECTORY": str(directory),
        "AUTH_API_URL": settings.public_base_url,
    }
    environment_file = directory / "environment.sh"
    environment_file.write_text(
        "\n".join(f"export {key}={shlex.quote(value)}" for key, value in variables.items()) + "\n"
    )
    environment_file.chmod(0o600)
    await database.dispose()
    return {
        "directory": str(directory),
        "environment": str(environment_file),
        "credentials": str(private_file),
        "action": str(directory / "action.json"),
    }
