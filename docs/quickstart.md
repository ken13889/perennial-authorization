# Quick start and authenticated review

## Install

Use Python 3.12 or later. From the extracted project directory:

```bash
python -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation ./packages/contracts .
source .venv/bin/activate
```

The source archive includes independent built distributions in `dist/`. The lightweight
contracts wheel needs only Pydantic; an observer need not install the server. The lock
also includes test/build tools so the supplied validation commands are reproducible.

## Create a disposable local review setup

```bash
perennial-auth init-dev --directory .demo
source .demo/environment.sh
perennial-auth serve
```

`init-dev` requires an empty directory. It creates an independently migrated SQLite
database, an explicitly selected fake local target, exact evidence bytes, a registered
schema and review policy, four separate principals, and randomly generated API keys.
It does not submit an action or execute an effect. Credentials are written with mode
0600 to `.demo/credentials.json`; the directory has mode 0700. No fixed demo password
or fallback administrator exists.

The server listens on `127.0.0.1:8080`. Open `http://127.0.0.1:8080/review` for the
reviewer console. In another terminal, activate the environment and select the
requester credential locally:

```bash
source .venv/bin/activate
source .demo/environment.sh
export AUTH_TOKEN="$(python -c 'import json; print(json.load(open(".demo/credentials.json"))["requester"])')"
perennial-auth submit .demo/action.json --idempotency-key observer:proposal:demo
```

Select the **reviewer** credential from the same private file when connecting the
console. The console lists pending actions, displays the exact canonical action,
candidate digest, destination, target precondition, policy reason, evidence identities
and retention state, and requires a reason and explicit review acknowledgement.
The credential remains only in page memory. A refresh or disconnect clears it.
Evidence bytes are in `.demo/evidence.json`; real evidence inspection belongs to the
configured authorized host. A content digest alone is not evidence that a report passed.

The default review deadline is `null`. Stopping the API and restarting it leaves the
review pending. A year of elapsed time does not change that review. Local approval
checks and acquires evidence pins synchronously; the worker also reconciles pin intents.

For the CLI review path:

```bash
export AUTH_TOKEN="$(python -c 'import json; print(json.load(open(".demo/credentials.json"))["reviewer"])')"
perennial-auth pending
perennial-auth detail approval_demo
perennial-auth evidence approval_demo artifact_demo
perennial-auth approve approval_demo --digest <displayed-action-sha256> --revision 1 \
  --reason 'Reviewed the exact candidate, evidence and destination.'
```

`deny` takes the same digest/revision/reason arguments. `cancel` is for the requester
or administrator and requires `--revision` and `--reason`. The CLI never fetches a new
revision silently while approving. A conflict requires inspecting the current state.

## Run the worker

```bash
source .demo/environment.sh
perennial-auth worker --once
perennial-auth worker
```

The worker handles retention pins, finite local expirations, configured provider
deliveries, authenticated notification pointers, provider polling and outcomes.
Local indefinite reviews have no expiration task. It has no notification recipients
until a host explicitly registers an approved route. SDK resolution is a separate
trusted integration worker described in `perennial.md`; it needs the host's exact
owner scopes, partition registry and scheduler.

## Execute the complete offline examples

These use disposable data, fake effects and in-process HTTP transports:

```bash
python examples/observer_promotion_demo.py
python examples/aap_finite.py
```

The observer example submits a generic `candidate.promote` action through the real
HTTP contract, approves it through the authenticated review endpoint, consumes the
durable decision feed, and invokes the shared `OperationGuard`. Its host effect
counter must be exactly one. A passed evaluation does not automatically promote.

For the Perennial examples, install the exact trusted SDK distribution first. See
`perennial.md` for restart, revocation and pending-completion demos. These use public
SDK APIs and do not replace or patch the SDK dispatcher.

## PostgreSQL local profile

Set `PYTHON_IMAGE` and `POSTGRES_IMAGE` to reviewed image references, and generate
`AUTH_DB_PASSWORD` and `AUTH_CURSOR_SECRET`. Release deployments should pin image
digests. Then run `docker compose up --build`. The migration job completes before
the API and worker start. The database volume is durable. Initialize the first
administrator explicitly with:

```bash
docker compose run --rm api init-admin --owner owner_example --principal admin_example
```

Store the returned token in your secret manager. Use the admin APIs to configure
requesters, reviewers, executors, exact grants, reviewer groups, schemas and policy.
The default PostgreSQL profile has no production target or evidence backend and
therefore blocks protected dispatch until a trusted host integration is configured.
Do not run `docker compose down -v` against retained data.
