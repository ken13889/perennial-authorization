# Deployment, credentials and recovery

## Production configuration

Run the API and technical workers as separate processes against the same independent
PostgreSQL authorization database. Use Python 3.12+, the hash-locked dependencies and
the built application/contracts wheels. `requirements-runtime.lock` contains the production
dependencies; the broader `requirements.lock` also includes verification/build tools.
The Docker runtime copies only the runtime environment. Pin container image digests in your release
manifest. `compose.yaml` is a loopback-bound disposable deployment profile, not a
preconfigured production installation. The optional withHuman profile deliberately
requires the operator's reviewed image, environment file, data path and container port.
No unverified upstream `:latest` tag is embedded.

Production settings require `AUTH_ENVIRONMENT=production`, a
`postgresql+psycopg://` database URL, HTTPS public origin and a randomly generated
`AUTH_CURSOR_SECRET` of at least 32 bytes. See `deploy/production.env.example`.
The cursor secret protects pagination integrity; it is not an execution token.
Keep database credentials, API keys, cursor keys, provider credentials and webhook
keys in a secret manager. The environment resolver accepts only explicitly named
`env:AUTH_SECRET_*` references for provider secrets.

Terminate TLS at a configured trusted ingress. The application has no cookie sessions,
wildcard CORS or trust of forwarded identity headers. The reviewer console sends its
bearer credential explicitly, keeps it in memory, enforces same-origin mutations,
renders source/evidence as text, and receives a restrictive CSP. Mutating a review
requires authenticated POST plus the inspected digest/revision. Clicking a review URL
does not approve anything. HTTP body and operation deadlines are bounded independently
from human waiting.

Install your trusted `AUTH_HOST_FACTORY=module:factory`. The object must implement
current permission checks, destination revision lookup and immutable evidence retention.
The separate optional `EvidenceReader` protocol provides authorized exact UTF-8 report
or diff reads. The host must read its durable artifact store, verify current owner /
principal / action membership and raise safe errors; inheriting a memory-only reader is
not sufficient. See [HOST_EVIDENCE_READER.md](HOST_EVIDENCE_READER.md). The default host
blocks protected execution. The development host and fake Harness are explicitly
disposable fixtures and do not provide a production sandbox, filesystem security or
real deployment engine.

The host effect must perform its own atomic target CAS and digest-bound operation
fence at the actual resource. Wire every API, CLI and tool path to that same guarded
core. Do not expose a direct deployment or shell path with broader credentials.

## Migrations and bootstrap

Back up durable data and quiesce effect starts before upgrading. Run:

```bash
perennial-auth migrate
perennial-auth init-admin --owner <owner-id> --principal <initial-admin-id>
```

The migration command recognizes only the supported ordered history. It rejects unknown
revisions, unexpected tables, missing columns/constraints and unversioned nonempty
databases. There is no drop/recreate reset or destructive downgrade. Application startup
checks readiness, and direct service users must also pass the first-write readiness gate.
Quiesce and restart processes around schema changes; the validated schema is cached for
the process's first-write admission rather than introspected on every transaction.

The bootstrap operation is a database-operator action for a new owner and cannot replace
an existing administrator. The token is returned once. Administrative HTTP operations
then register current principals, reviewer groups, resource grants/bindings, schemas,
policies and provider references. Requester, executor and reviewer identities should be
separate; a generic service principal does not acquire review privileges implicitly.

The registry stores actual action schema digests. The shared golden wire fixture's
`cccc...` schema hash is a protocol test value, not a registered executable schema.
`init-dev` and the examples compute/register real schemas without altering the fixture.

## Credential and configuration rotation

`POST /v1/admin/credentials` issues a random high-entropy token for an existing principal.
It returns `key_id` and the token once; persistence retains only its SHA-256 digest.
Credential kind imposes an additional scope ceiling. A service-kind token issued to an
administrator principal still cannot administer or review. Every request reloads the
principal, intersects current scopes and groups with the authenticated context, and
checks current resource grants. Admin credential issuance/revocation uses the same
owner transaction fence as identity revocation.

Create a replacement credential, update the approved secret consumer and revoke the old
key with `DELETE /v1/admin/credentials/{key_id}`. Disable the principal or revoke grants
for immediate access revocation. Revoking a grant after SDK approval still blocks the
actual guarded handler. Do not rewrite the historical approval as a denial.

Provider instance and endpoint identities cannot be reassigned. Register a new provider
ID for a new instance, activate an explicit new policy/profile for new actions, and keep
the old mapping until its pending work is resolved. Secret references may rotate with
operator coordination. Restart the provider runtime after changed configuration; the
configuration endpoint returns `reload_required=true`. A missing or invalid external
secret creates a visible per-provider hold while local review remains available.

Webhook keys may include current and previous keys during the deliberate rotation window.
Only configured registration and instance identities are accepted; the callback body
cannot choose the local owner. Validation uses the original header sequence and exact
raw bytes. Duplicate signature headers, altered bodies, stale timestamps and wrong
instance/registration values fail closed. The durable inbox commits before a 2xx response.

Rotating the cursor secret intentionally invalidates old cursors. Clients should read
the owner feed again from its initial page and deduplicate immutable decision IDs.
They must not invent a new sequence position or infer unavailable history.

## Technical workers

`perennial-auth worker` runs a bounded cycle every two seconds. Outbox work is leased one
item at a time; each completion checks the lease fence. Provider network work does not
hold SQL locks. Crashed workers leave retryable durable intents. Same-operation keys
survive retries and process restarts. Provider polling also stores its attempt count,
due time and last safe error; `Retry-After` can delay beyond the normal exponential
backoff. Credential/permission/conflict errors are visible holds, not random-key retries.

The generic worker handles evidence acquisition/release, selected provider submission,
cancellation/outcome, authenticated notification pointers and explicitly configured
notification routes. The optional SDK resolution worker uses its own leased intents
and immutable router. Embed it through `AuthorizationWorker(resolution_worker=...)`
or run it in a host process using `docs/perennial.md`. The host scheduler performs the
actual public SDK runnable lookup/resume; resolving approval alone does not execute it.

For blocked technical deliveries, inspect `GET /v1/admin/deliveries/blocked`, restore
the missing configuration or evidence, then post the inspected `expected_fence` to
`/v1/admin/deliveries/{id}/requeue`. This requeues the same delivery identity. It cannot
reset an effect claim or create another start attempt. For a held provider poll, use
`POST /v1/admin/provider-requests/{request_id}/retry` with an explicit recovery reason.

No notifier is enabled automatically. `NotificationRoute` instances and their exact
recipients must be supplied by the trusted host. Notifications contain identifiers
and digest/revision hints, not raw candidate arguments or authoritative approval tokens.

## Evidence inspection and retention

The review detail comes from the retained canonical action. For authorized UTF-8 reports
and diffs up to 1 MiB, `GET /v1/actions/{id}/evidence/{artifact_id}` invokes the trusted
reader, verifies exact byte size and SHA-256, rechecks access and returns text. The console
uses `textContent`; HTML-like evidence never runs. Larger or binary evidence remains an
authorized host inspection task. Missing, changed or inaccessible evidence is explicit;
it cannot be silently shown as verified.

The observer/host must retain candidate/evidence before proposal and maintain pins until
the authorization pin acquisition is acknowledged. Pin acquisition/reconciliation is
idempotent and journaled. Pending reviews cannot be garbage-collected by age.

Release is a separate explicit retention decision. An administrator posts a reason to
`/v1/admin/actions/{id}/release-evidence`; the worker reconciles `evidence.release`.
Only denied/cancelled/expired actions, or approved actions with definitively succeeded/
failed executions, are eligible. Approved-but-unstarted and uncertain effects retain
their evidence. Active pin leases prevent release until reconciled; queued and expired
pin intents are fenced. **The production host must persist a monotonic action-specific
release tombstone across processes and restarts**, so a stale pin call cannot reacquire
released retention. Release does not delete canonical actions, decisions, receipts or audit.

## Runtime and platform support

Production uses PostgreSQL and the default asyncio event loop of the selected Python
runtime. Native Windows PostgreSQL operation requires an explicitly selected
`WindowsSelectorEventLoopPolicy`; psycopg's async driver does not support the default
Proactor loop. Select it in the host process before creating the engine and document it
in that deployment. This is a platform configuration requirement, not an authorization
state-machine behavior. The SQLite development profile is not a production substitute.

## Uncertain effects and cancellation

Inspect `/v1/admin/executions/unresolved` and the host's operation journal using the
retained execution ID, action digest and dispatch fence. An interrupted consume or start
is a reconciliation problem. Do not generate a new execution ID to escape a conflict.

| Observation | Recovery |
|---|---|
| No claim exists | Restore permissions/configuration, then claim the approved exact action if still valid |
| AAP consume response lost | Replay the original consume key or inspect its retained proof; no effect until consumption is confirmed |
| Approval expired before actual start | Block it; create an explicitly new proposal/review if work is still wanted |
| Start intent exists, no definitive host receipt | Preserve uncertainty and investigate; no automated dispatch |
| Host proves success/failure for original attempt | Admin records the exact `ExecutionReceipt` plus immutable host proof through `/v1/admin/actions/{id}/reconcile` |
| SDK run was cancelled | Retain `late_ignored`; do not wake or transplant the cancelled execution |
| SDK decision applied but local acknowledgement lost | Replay the same resolution and accept the SDK duplicate receipt |
| Hook committed but SDK never deferred | Inspect public SDK state/events and mark the immutable linkage orphaned |

Proof-backed reconciliation requires a retained `artifact_id` and lowercase SHA-256.
The administrator attests to actual authenticated host evidence; a timeout is not proof.
The original uncertain receipt remains in the audit history. A reconciliation never
grants a second execution attempt.

Cancellation is CAS on a pending review. After approval, use an execution hold or revoke
current grants to stop unstarted work. Already-started work may need host cancellation
and inspection; this service cannot promise rollback of an external effect. A rollback
is a separately bound action with its own target revision and approval.

## Backup and restore

Take consistent PostgreSQL backups together with the approved secret-reference inventory,
provider instance mappings, host operation journals, retained artifacts and SDK routing
configuration. Restore into a private environment first. Validate schema readiness and
restore the same canonical bytes and identifiers. Give a restored independent SDK database
a distinct environment identity unless it is a controlled recovery of the same host role.

Before enabling dispatch, reconcile started claims against the host and provider.
Restore cannot erase external effects; replaying a database backup must not repeat them.
Re-establish current permissions and evidence pins. Run the fault/integration suite with
disposable resources and then enable the trusted scheduler. Never share trial credentials
or target namespaces with production.

## Health and operational signals

`/health/live` reports process liveness. `/health/ready` validates the local DB/schema;
provider unavailability does not erase the local review queue. Authenticated
`/v1/providers/health` reports safe owner-scoped loaded/held provider configuration and
last poll status without initiating network work. `/metrics` requires administrator
scope and returns only that owner's aggregate gauges, without owner/action/run labels.

Metrics include pending count/age, approved/denied count, average decision latency,
outbox/inbox lag, blocked deliveries, provider errors/held polls, unresolved SDK
deferrals and effect intents, orphans, blocked/uncertain effects, expired start approvals,
signature failures, and evidence pin debt. Alert on sustained reconciliation debt,
conflicting terminal decisions, uncertainty, invalid signatures and provider holds.
Do not log Authorization headers, provider credentials, raw arguments or evidence bodies.

## Validation before a real deployment

The delivered report separates completed offline integration from external gates.
Run the included PostgreSQL concurrency/feed tests on a disposable PostgreSQL instance.
Validate the selected pinned withHuman deployment, TLS ingress, secret rotation, storage
restore, target atomicity and real host evidence pins. The real observer/Harness projects
were not supplied as implementations; their actual access-control and operation-journal
contracts require joint deployment testing. These are host-specific validation gates,
not reasons for the service to fall back to a permissive provider.
