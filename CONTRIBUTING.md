# Development and release discipline

Use the hash-locked Python environment documented in `README.md`. The core server
must remain independently installable without the SDK, observer, GEPA, withHuman or
model inference. Optional integrations use public interfaces and explicit capability
checks. Do not import reference source files into production code.

Run `python -m pytest`, `python -m ruff check src tests examples scripts`, and
`python -m ruff format --check src tests examples scripts`. The SDK integration tests
require the trusted optional SDK release. `AUTH_TEST_POSTGRES_URL` enables the real
PostgreSQL gates; use an explicitly disposable service. The test fixture creates and
drops only its own randomly named schemas.

Freeze shared contracts and golden bytes. Any incompatible canonicalization or wire
change requires a coordinated contract version. Never edit an already released
migration snapshot; add an ordered migration and a data-preserving upgrade test.
Schema readiness checks must be updated deliberately for the new head.

Use fault tests for meaningful boundaries: claim/start races, cancellation, lost
acknowledgement, current revocation, retained evidence, unknown effects, immutable
SDK routing and provider expiry. Do not weaken a failure test to manufacture an allow.

Before packaging:

```bash
python scripts/export_openapi.py
python -m build --no-isolation packages/contracts
python -m build --no-isolation
python scripts/verify_release.py
python scripts/package_release.py
```

Update `docs/validation.md` and preserve JUnit output with the actual test results.
Describe external tests not run. Keep generated credentials, temporary databases,
cache directories, production secrets and reference vendor source out of releases.
The package script creates a manifest of exact file SHA-256 hashes and a clean archive.

Releasing an artifact does not authorize deployment, provider provisioning, real
notifications or production effects. Those require the host's explicit configuration
and normal operating permissions. No generic exactly-once execution claim is valid
without the relevant external host's durable fence and receipt semantics.
