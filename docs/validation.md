# Validation report — 2026-11-15 (release 1.2.2 / observer 0.1.1)

## Result

The complete implementation suite finished with **192 passed, 2 skipped, 2 deselected,
0 failed** in the final offline run. The two skips are the opt-in observer profiles,
which need the sibling observer source on `PYTHONPATH`; run that way they add four
orchestration tests and one client profile, all passing. The two deselected cases are
`tests/test_core_postgres.py`: they require a disposable PostgreSQL service that was not
started for this continuation. `docs/test-results.xml` preserves the JUnit results.
All source, tests, examples and scripts pass Ruff lint. The authoritative contracts
artifact remains `continuum-authorization-contracts==1.2.0` (unchanged bytes); the core
wheel is `continuum-authorization==1.2.2` and the observer is `0.1.1`.

An out-of-tree joint run imported the sibling observer source (not an installed
wheel) and exercised the real observer `AuthorizationClient` and `PromotionService`
against the real ASGI application: submit, review, claim, typed dispatch, uncertain
report, refusal of recovery by the executor, proof-backed operator reconciliation,
identical replay, a pre-commit recovery outage across a service restart, a lost
reconciliation response, a failed uncertain report delivered later, and a bounded
scheduled tick that delivers a later receipt while the acknowledged head is skipped.
It passed, but is not certification of an installed joint environment.

The original, unchanged handoff was also revalidated independently: its validator
verified **296 retained files**, Python syntax, JSON, schemas and golden wire; its
original **18 tests passed**. The optional SDK source was not modified.

## 2026-11-16 authorization conformance lane

The findings-remediation authorization lane added fifteen focused tests across three
modules and no runtime, wire, schema or migration change:

- `tests/test_evidence_conformance.py` (6 tests) proves the public detail/evidence route
  contract against a file-backed `DurableArtifactHost`: exact bytes, owner and action
  membership, current permission reload, tampering, missing/resized bytes, binary and
  oversize failures, revocation during a paused read, and escaped reviewer text.
- `tests/test_credential_lifecycle.py` (6 tests) proves fresh principal/grant reloads on
  a reused credential, expiry, revocation and disablement, owner-scoped cleanup, the
  dedicated local-testing-only self-test reviewer, immutable `decided_by`, and that a
  failed credential never gains broader authority.
- `tests/test_shared_idempotency.py` (3 tests) proves run-qualified keys create distinct
  actions, exact replay is stable, changed payload/evidence conflicts, and two owners
  can reuse identifiers without aliasing.

The complete offline suite for that first pass finished with **197 passed, 4 skipped,
0 failed**. The four
skips are the optional pinned Continuum SDK and observer artifacts plus the
editable-checkout wheel self-containedness assertion in this environment. JUnit
results are in `docs/findings-2026-11-16/authorization-conformance-results.xml`. Ruff
passes across `src`, `tests`, `scripts` and `examples`. PostgreSQL gates were not rerun because no
schema, query or concurrency implementation changed. No authorization core defect was
reproduced; the F6 lab failure is app host wiring. The detailed disposition is in
[findings-2026-11-16/AUTHORIZATION_CONFORMANCE.md](findings-2026-11-16/AUTHORIZATION_CONFORMANCE.md)
and the host callback guidance is in [HOST_EVIDENCE_READER.md](HOST_EVIDENCE_READER.md).

## 2026-11-16 post-recheck acceptance pass

`RECHECK.md` accepted the authorization core within the tested scope and assigned the
remaining blocking work to the SDK/app and observer lanes. This pass added the two
authorization-side acceptance checks that are testable without those joins, again with
no runtime, wire, schema or migration change:

- `tests/test_prior_database_provisioning.py` (2 tests) proves a recognized prior database
  can gain current human/self-test identities additively while every historical action,
  request ID, grant and immutable decision keeps its exact stored bytes and identity. It
  also proves the core still rejects unprovisioned and disabled principals, refuses to
  mint credentials for them, and refuses an in-place identity rewrite.
- `tests/test_credential_origin.py` (4 tests) proves credential retirement is
  origin-qualified: database B cannot revoke a key issued in database A, the A key stays
  valid, audit history stays in the origin database, current administrator permission is
  rechecked, and expiry versus confirmed revocation remain distinct states.

The complete offline suite finished with **203 passed, 4 skipped, 0 failed** in this pass.
The same four optional-artifact skips apply. Evidence is in
`audit/conformance-acceptance.log` and `audit/conformance-acceptance.xml`. Ruff passes
across `src`, `tests`, `scripts` and `examples`. PostgreSQL gates were not rerun because
no schema, query or concurrency implementation changed. The installed-wheel joint
conformance remains blocked on the SDK/observer joins and was not performed.


## Verification performed

| Check | Result |
|---|---|
| Shared interop source and integration document hashes | Every declared baseline entry verified; amendments recorded in `packages/contracts/BASELINE_AMENDMENTS.md` |
| Canonical golden bytes and digest | Passed; wire bytes unchanged |
| Authoritative contracts install order | Both wheel install orders import the same namespaced package |
| Typed dispatch start and bounded review pages | Passed against the authenticated ASGI application |
| Requester/executor transport separation | Wrong-role and cross-owner routing fail closed; no effect before dispatch |
| Operator recovery and replay | Separate recovery identity; identical proof replay returns the retained outcome; different proof conflicts |
| Packaged schemas | `ActionPage` and `DispatchStartReceipt` load from installed resources and validate payloads |
| Remote receipt binding | Mismatched request/execution/digest, empty fence and malformed bodies fail before any host call |
| Observer recovery durability | Durable report intent survives a pre-commit outage and a process restart; one host effect; acknowledgement tied to the exact receipt |
| Reviewer queue concurrency | Real `app.js` in Node with controlled completions: one in-flight continuation, no duplicate append, stale success rejected, disconnect resets |
| Reviewer stale failures | Stale connect/refresh/continuation failures cannot clear a newer login, change status, or alter lock/cursor; current failures stay visible |
| Scheduled delivery fairness | Durable keyset cursors with per-tick state rotation; all three terminal states serviced at `limit=1`; unavailable head does not starve others; owner-scoped |
| Installed-artifact joint run | Core/contracts/observer wheels on the front of `sys.path`, imports verified from that target: joint profiles and contracts tests **13 passed, 1 skipped** |
| Contracts test layouts | Editable checkout: 8 passed, 1 skipped. Installed wheel from the same checkout: editable-only assertion skipped, wheel self-containedness and schema checks executed |
| Server/public wire models, JSON schemas and OpenAPI | Exported and validated |
| Typed HTTP errors, authenticated review, credentials and scope ceilings | Passed |
| Exact report/diff bytes, missing/tampered evidence, output escaping path | Passed; browser JS syntax checked |
| CAS/idempotency, concurrent approval, claim and dispatch races | Passed with durable local test databases |
| Review restart and 366-day wait | Passed; no default deadline |
| Data-preserving 0001→0002 migration and incompatible schema refusal | Passed |
| Evidence release, stale acquisition fencing and retained uncertain work | Passed |
| Real pinned SDK public-API integration | Passed with scripted model and disposable SDK stores |
| AAP protocol/webhook/core integration | Passed with deterministic HTTP fixtures and durable journals |
| API/CLI opaque path identifiers and duplicate-header handling | Passed |
| Provider cancellation, polling backoff, secret/configuration holds | Passed |
| Source distributions and wheels | Both distributions built successfully |
| Wheel static resources | UI, migrations, provider OpenAPI/license, public schemas/fixtures present |
| Clean wheel install | Succeeded with hash-locked dependencies in a separate environment |
| Core without optional SDK | Verified no `continuum_agent` installed; full observer promotion demo passed |

The API and HTTP provider tests use in-process ASGI/MockTransport execution. They
exercise actual request parsing, authentication, policy and persistence without opening
network sockets. The SDK tests use the actual supplied public SDK implementation,
with no live model inference.

## Executed examples

| Example | Observed result |
|---|---|
| `observer_promotion_demo.py` | Null review deadline, authenticated approval, feed checkpoint, one fake host effect, succeeded receipt; also run from installed wheels without SDK |
| `continuum_review_demo.py` | `waiting_authorization` → restart → resolution → completed; one effect and one transcript result |
| `continuum_revocation_demo.py` | Grant revoked after stored allow; zero effects, execution remains not started |
| `continuum_pending_demo.py` | Foreground and background accepted jobs; accepted then duplicate completion receipts; one effect each |
| `harness_guard_demo.py` | Lost acknowledgement; exactly one fake host effect, local uncertain state, host success evidence, no automatic retry |
| `aap_finite.py` | Pending → approved → consumed claim under explicit finite limits; no host effect |

## Tested versions

| Component | Version |
|---|---|
| Python | 3.12.14 |
| Authorization server / contracts | 1.2.0 / 1.2.0 |
| Continuum SDK | 0.1.0; supplied commit `f680da40857fb7a95deaed5aeab01a1d10a1f5dd` |
| Pydantic | 2.14.3 |
| SQLAlchemy | 2.0.57 |
| Alembic | 1.20.1 |
| psycopg / psycopg-binary | 3.3.9 |
| FastAPI | 0.163.1 |
| HTTPX | 0.28.1 |
| Typer | 0.29.1 |
| pytest / pytest-asyncio | 9.2.0 / 1.5.0 |
| Ruff | 0.17.5 |
| AAP OpenAPI | 1.0.0; SHA-256 recorded in `UPSTREAM_NOTES.md` and checked by tests |

The dependency locks include exact versions and distribution hashes. The optional SDK
is installed from the separately trusted supplied release; it is not vendored into the
server or pulled into the core runtime.

## Explicit external validation limits

These limits describe the original 1.0.0 environment. Later audit runs used a
disposable PostgreSQL 18.7 container successfully with the selector event loop; that
is recorded in `INTEGRATION_AUDIT.md`, and this continuation did not repeat it.

**Live PostgreSQL (historical 1.0.0 run):** the environment had no Docker executable
and rejected Unix socket creation with `PermissionError: Operation not permitted`. A
disposable PostgreSQL startup was attempted and stopped at that capability boundary. The PostgreSQL DDL
compilation and schema/migration tests passed, but these do not substitute for executing
the actual PostgreSQL concurrency tests. `tests/test_core_postgres.py` includes those
gates: submission/claim races and a feed frontier blocked behind a slow/rolled-back
transaction, using independently named disposable schemas.

Run them outside this restricted workspace:

```bash
docker compose -f compose.test.yaml up -d --wait
export AUTH_TEST_POSTGRES_URL='postgresql+psycopg://authorization_test:<test-password>@127.0.0.1:55432/authorization_test'
python -m pytest tests/test_core_postgres.py -q
```

Set the documented test image/password environment variables first. Use a disposable
server with permission to create its isolated test schemas, not a production database.

**Live withHuman:** no self-hosted service, credentials or verified image digest were
available. The adapter follows the pinned official OpenAPI and passed 55 dedicated
provider/webhook/integration cases, but no live vendor compatibility, TLS, credential
rotation or volume-restore result is claimed. The configurable optional deployment
profile requires a reviewed immutable image reference and its actual configuration.

**Real observer/Harness and production effects:** Harness was provided as a plan and
the independent observer implementation was not supplied. Their boundaries are explicit
Protocols and contract-only fixtures. A real host must implement atomic resource CAS,
current permissions, operation receipts, evidence reads/pins and persistent release
tombstones. No production target, external recipient or live model was exercised.

**Container and browser execution:** Docker images/Compose were not launched here.
The review UI resources, same-origin controls, response security headers, API workflow
and JavaScript syntax were checked; a browser-based visual layout test was not run.

## Reproduce

```bash
python -m pytest tests -q --junitxml=docs/test-results.xml
python -m ruff check src tests examples scripts
python -m ruff format --check src tests examples scripts
node --check src/continuum_authorization/ui/app.js
python scripts/export_openapi.py
python -m build --no-isolation packages/contracts
python -m build --no-isolation
python scripts/verify_release.py
```

The release manifest and package script record the exact delivered file hashes. The
validation boundaries above remain visible rather than being relabeled as successful
live integration or permissive fallback behavior.
