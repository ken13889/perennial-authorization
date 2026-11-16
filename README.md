# Continuum Authorization

A standalone Python authorization service implementing the supplied **Authorization
stack** handoff. The default local review queue has no deadline. A review binds one
canonical action; the executor independently checks current access, retained evidence,
target revision, execution validity and the single attempt claim before an effect.

## Start here

- [Quick start and authenticated review](docs/quickstart.md)
- [Architecture and host boundaries](docs/architecture.md)
- [Continuum integration](docs/continuum.md)
- [Optional AAP integration](docs/aap.md)
- [Deployment, credentials and recovery](docs/operations.md)
- [Requirement traceability](docs/traceability.md)
- [Validation results](docs/validation.md)
- [Host evidence reader and review links](docs/HOST_EVIDENCE_READER.md)
- [Authorization conformance report (2026-11-16)](docs/findings-2026-11-16/AUTHORIZATION_CONFORMANCE.md)
- [Frozen integration contract](docs/INTEGRATION.md)

Python **3.12+** is required. Production persistence is PostgreSQL with SQLAlchemy
async and psycopg. SQLite is explicitly limited to local demonstrations and tests.
The core needs neither model inference nor the Continuum SDK, observer, or withHuman.

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation ./packages/contracts .
```

The dependency lock records the tested runtime and verification dependencies. Install
the optional Continuum SDK separately from its trusted release; the supplied reference
at commit `f680da40857fb7a95deaed5aeab01a1d10a1f5dd` is the integration baseline.

```bash
continuum-auth init-dev --directory .demo
# Use the generated local configuration as described in docs/quickstart.md.
```

No credentials, provider instances, notification recipients or production effects are
created by installing the package. Migrations are explicit; application startup only
checks readiness. No durable database is dropped or recreated during an upgrade.

## Public interfaces

`continuum-authorization-contracts` is independently installable and contains the
unchanged `interop_v1.py`, published schemas and golden canonical fixtures.

| Endpoint | Purpose |
|---|---|
| `POST /v1/actions` | Submit exact action with required `Idempotency-Key` |
| `GET /v1/actions/{id}` | Fetch immutable binding and review/execution state |
| `GET /v1/actions/{id}/detail` | Inspect the retained action and evidence pins |
| `GET /v1/actions/{id}/evidence/{artifact_id}` | Read authorized exact UTF-8 report or diff bytes |
| `POST /v1/actions/{id}/decision` | Authenticated approve/deny with revision and digest |
| `POST /v1/actions/{id}/cancel` | Requester/admin cancellation with revision |
| `POST /v1/actions/{id}/claim` | Reserve the exact execution attempt |
| `POST /v1/actions/{id}/dispatch` | Recheck and return the typed single effect-start fence |
| `POST /v1/actions/{id}/execution` | Record a bound execution receipt |
| `GET /v1/capabilities` | Local review provider capabilities |
| `GET /v1/decisions` | Durable owner-scoped reconciliation feed |
| `GET /v1/reviews` | Bounded, cursor-continued authorized pending queue |
| `GET /v1/providers/health` | Safe owner-scoped configured provider and polling status |
| `/v1/admin/*` | Schema, policy, identity, grants, credentials and holds |
| `GET /review` | Minimal authenticated reviewer console |

The service returns typed safe errors. API keys are generated with high entropy,
stored as hashes, scoped by credential kind, and checked against current principal
and grant records on every operation. Browser mutations enforce the configured origin;
the console keeps credentials only in memory and renders candidate data as text.

## Execution guarantees

Review approval, current permissions, the SDK lifecycle, and actual external effects
have separate owners. Approval does not grant filesystem, network or target credentials.
The host must enforce its own target compare-and-set and effect fence. A lost effect
acknowledgement becomes `uncertain`; recovery reconciles the existing attempt and never
creates a replacement execution key to hide an ambiguous outcome.

Local review supports an actual null deadline. The optional AAP 1.0.0 adapter requires
an explicitly finite review window and an unexpired execution-start approval. Provider
failure never switches the action to a different provider or changes its decision.

## Verify

```bash
python -m pytest
python -m ruff check src tests examples scripts
python scripts/export_openapi.py
python -m build packages/contracts
python -m build
```

Set `AUTH_TEST_POSTGRES_URL` to a **disposable** PostgreSQL database for the optional
PostgreSQL suite. See `docs/validation.md` for exactly which checks ran in the build
environment and which external integrations still need deployment-specific validation.
