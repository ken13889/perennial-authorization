"""Authenticated reviewer CLI and explicit administrative process commands."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import httpx
import typer

app = typer.Typer(no_args_is_help=True, help="Durable authorization review and operations.")


def _output(value):
    typer.echo(json.dumps(value, indent=2, ensure_ascii=False))


def _request(method: str, path: str, *, body=None, headers=None, query=None):
    token = os.environ.get("AUTH_TOKEN")
    if not token:
        raise typer.BadParameter("Set AUTH_TOKEN to the current authenticated credential.")
    base = os.environ.get("AUTH_API_URL", "http://127.0.0.1:8080").rstrip("/")
    try:
        with httpx.Client(base_url=base, timeout=10, follow_redirects=False) as client:
            response = client.request(
                method,
                path,
                json=body,
                params=query,
                headers={"Authorization": f"Bearer {token}", **(headers or {})},
            )
            if response.is_error:
                try:
                    error = response.json()
                    typer.echo(
                        f"{error.get('code', 'request_failed')}: {error.get('message', 'Request failed')}",
                        err=True,
                    )
                except ValueError:
                    typer.echo(f"HTTP {response.status_code}: request failed", err=True)
                raise typer.Exit(1)
            return response.json() if response.content else None
    except httpx.HTTPError:
        typer.echo("The authorization service could not be reached. No permission was granted.", err=True)
        raise typer.Exit(1) from None


@app.command()
def pending(
    limit: Annotated[int, typer.Option(min=1, max=500)] = 100,
    after: Annotated[str | None, typer.Option(help="Opaque continuation cursor")] = None,
):
    """List one bounded page of authorized pending review requests."""
    query = {"limit": limit}
    if after:
        query["after"] = after
    _output(_request("GET", "/v1/reviews", query=query))


@app.command()
def detail(request_id: str):
    """Display the retained exact action, digest, policy and evidence pins."""
    _output(_request("GET", f"/v1/actions/{quote(request_id, safe='')}/detail"))


@app.command()
def evidence(request_id: str, artifact_id: str):
    """Read an authorized exact UTF-8 report or diff, verified against its pinned digest."""
    _output(
        _request("GET", f"/v1/actions/{quote(request_id, safe='')}/evidence/{quote(artifact_id, safe='')}")
    )


@app.command()
def submit(
    action_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    idempotency_key: Annotated[str, typer.Option()],
):
    """Submit a versioned action with a stable idempotency key."""
    _output(
        _request(
            "POST",
            "/v1/actions",
            body=json.loads(action_file.read_text()),
            headers={"Idempotency-Key": idempotency_key},
        )
    )


def _decision(request_id: str, digest: str, revision: int, reason: str, choice: str):
    _output(
        _request(
            "POST",
            f"/v1/actions/{quote(request_id, safe='')}/decision",
            body={
                "action_sha256": digest,
                "expected_revision": revision,
                "decision": choice,
                "reason": reason,
            },
        )
    )


@app.command()
def approve(
    request_id: str,
    digest: Annotated[str, typer.Option()],
    revision: Annotated[int, typer.Option(min=1)],
    reason: Annotated[str, typer.Option()],
):
    """Approve exactly the digest and revision the reviewer inspected."""
    _decision(request_id, digest, revision, reason, "approved")


@app.command()
def deny(
    request_id: str,
    digest: Annotated[str, typer.Option()],
    revision: Annotated[int, typer.Option(min=1)],
    reason: Annotated[str, typer.Option()],
):
    """Deny the inspected immutable action."""
    _decision(request_id, digest, revision, reason, "denied")


@app.command()
def cancel(
    request_id: str, revision: Annotated[int, typer.Option(min=1)], reason: Annotated[str, typer.Option()]
):
    """Cancel a pending request with an explicit revision precondition."""
    _output(
        _request(
            "POST",
            f"/v1/actions/{quote(request_id, safe='')}/cancel",
            body={"expected_revision": revision, "reason": reason},
        )
    )


@app.command()
def decisions(after: Annotated[str | None, typer.Option()] = None):
    """Poll the owner-scoped durable decision feed."""
    _output(_request("GET", "/v1/decisions", query={"after": after} if after else None))


@app.command()
def migrate():
    """Apply ordered migrations; never reset an existing database."""
    from continuum_authorization.config import Settings
    from continuum_authorization.persistence.database import Database

    settings = Settings.from_env()

    async def run():
        database = Database(
            settings.database_url.get_secret_value(), allow_sqlite=settings.environment != "production"
        )
        try:
            await database.migrate()
        finally:
            await database.dispose()

    asyncio.run(run())
    typer.echo("Authorization schema is ready.")


@app.command("init-admin")
def init_admin(owner: Annotated[str, typer.Option()], principal: Annotated[str, typer.Option()]):
    """Bootstrap one initial administrator using explicit database operator access."""
    from continuum_authorization.api.auth import DatabaseTokenBackend
    from continuum_authorization.config import Settings
    from continuum_authorization.identity import Principal
    from continuum_authorization.persistence.database import Database
    from continuum_authorization.service import AuthorizationService

    settings = Settings.from_env()

    async def run():
        database = Database(
            settings.database_url.get_secret_value(), allow_sqlite=settings.environment != "production"
        )
        try:
            await database.check_ready()
            service = AuthorizationService(
                database, cursor_secret=settings.cursor_secret.get_secret_value().encode()
            )
            administrator = Principal(
                owner_id=owner, principal_id=principal, role="service", scopes={"admin", "read"}
            )
            await service.bootstrap_principal(administrator)
            key, token = await DatabaseTokenBackend(service).issue(administrator, principal, "admin")
            _output({"key_id": key, "token": token})
        finally:
            await database.dispose()

    asyncio.run(run())


@app.command("init-dev")
def init_dev(directory: Annotated[Path, typer.Option()] = Path(".demo")):
    """Create an explicitly disposable local review demo with generated credentials."""
    from continuum_authorization.development import initialize_demo

    _output(asyncio.run(initialize_demo(directory)))


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8080,
):
    """Run the API after explicit migration and identity configuration."""
    import uvicorn

    uvicorn.run(
        "continuum_authorization.api.app:app_factory",
        factory=True,
        host=host,
        port=port,
        proxy_headers=False,
        server_header=False,
    )


@app.command()
def worker(once: Annotated[bool, typer.Option()] = False):
    """Process durable deliveries, evidence intents and finite review expiry."""
    from continuum_authorization.workers.runner import run_worker

    asyncio.run(run_worker(once=once))


if __name__ == "__main__":
    app()
