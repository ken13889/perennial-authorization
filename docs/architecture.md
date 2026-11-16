# Architecture and trust boundaries

## Independent authorities

The authorization database owns canonical action bytes, schema registrations,
immutable policy revisions, reviewer decisions, integration intents, claims and audit
records. It never writes Continuum or observer tables. Continuum owns its run/tool
lifecycle and transcript. The observer owns candidate generation and evaluation.
The host owns resource permissions, credentials, evidence retention, target revisions
and the actual fenced operation journal.

The default service imports neither the SDK nor model libraries. All policy evaluation
is deterministic. Action payloads cannot select Python code, grant themselves roles,
pick a reviewer, configure a provider, or change the active policy revision.

## Proposal and decision

1. The transport authenticates a hashed credential, resolves its current stored
   principal, and applies the credential-kind scope ceiling.
2. The service verifies the complete supplied Actor against that identity. It checks
   current owner/resource/project grants, schema registration and payload validation.
3. The action is copied through canonical JSON, retained as bytes and SHA-256 hashed.
   Owner/request/key replay must match every byte. An altered key binding conflicts.
4. The active trusted policy evaluates registered facts with bounded predicates.
   Matching explicit denies win; otherwise ordered rules choose allow or review.
   Unknown schemas, unavailable policy, mismatched resource bindings and ungranted
   operations fail closed. Production candidate promotion always requires review.
5. A local transaction creates the action, evidence pin intents, provider outbox when
   selected, and any immutable SDK link. No remote provider call holds a database lock.
6. Human review uses current authorized reviewer identity/group and the exact digest
   and revision. A separate reviewer is required for configured production resources.
   The first terminal outcome wins. Exact retries are idempotent; corrections are
   new requests. Holds are independent from immutable decisions.

An owner transaction lock allocates the decision-feed frontier in the same transaction
as the terminal decision. A concurrent slow transaction cannot allocate a cursor that
is skipped by a later commit. Cursors are HMAC-bound to owner, epoch, feed and position;
they are opaque checkpoints rather than PostgreSQL sequence IDs.

## Resource and policy registration

Schemas are immutable by owner/kind/version/digest. They must be object schemas,
forbid additional properties, describe each field and resolve references locally.
The service does not load model-provided classes or fetch external schema URLs.

Trusted `ResourceBinding` records map target/environment to project, resource class
and binding revision. `ResourceGrant` restricts operation, action kind, environment,
resource and optional project. The exact trusted resource binding at proposal is
retained and must still match at dispatch. A test purpose does not grant production
access. The host performs its own permission checks in addition to these service
records. Policies are immutable; activating new semantics blocks proposals tied to
the previous revision instead of silently rebinding an approval.

## Effect lifecycle

Review states and effect states are separate. `approved` says which proposal was
reviewed; it does not say whether work began or completed.

| Boundary | Required proof |
|---|---|
| Claim | Approved exact digest, current executor grant, no hold, exact target precondition, available pinned evidence, valid execution-start window |
| Provider preparation | The selected AAP instance authenticates the current request and confirms consumption under the retained attempt key |
| Dispatch | Repeat current permission/evidence/target checks; compare-and-set the sole start intent and issue its fence |
| Actual host effect | Host current access and target CAS, digest-bound operation ID and dispatch fence, host-owned idempotency |
| Receipt | Same action, executor and execution ID; identical terminal retry or an audited conflict |
| Uncertain recovery | Read-only host inspection and an immutable proof reference; no automatic new attempt |

`OperationGuard` is the shared operation boundary for SDK, HTTP, CLI and observer
clients. Protected host functions must not expose a second unguarded entry point.
`adapters.remote.RemoteAuthorizationClient` binds an out-of-process worker to the same
boundary with separate requester and executor transports; it never retries a mutating
request. The host still verifies and enforces the returned dispatch fence at its own
effect boundary. A broad
shell tool must run with restricted OS/network credentials appropriate to the action;
this package is not an operating-system sandbox.

A committed start intent followed by a crash is discoverable in the unresolved
execution queue. The system cannot know whether an arbitrary remote effect happened
without the host's evidence. It never promises generic exactly-once external effects.
Failure before effect start may be blocked; ambiguous failure after the start intent
is uncertain. Neither status turns approval into a new reusable attempt.

## Unlimited review, bounded technical work

`review_deadline=None` has no age-based transition. Local workers only expire explicit
finite deadlines. The provider capability contract distinguishes actual indefinite
waiting from a large finite timeout. AAP rejects unlimited selection before submission.
Its separate `execution_not_after` is checked at consume and dispatch, including
after successful idempotent consume replay.

HTTP requests, callback body size, provider network calls, worker leases and retries
are bounded. None of those technical timeouts imply human consent. Workers persist
fenced acknowledgements and retry the same logical operation. Notifications are
authenticated hints; fetched provider state and the durable decision feed are authority.

## Persistence and schema ownership

SQLAlchemy async repositories use a separate database. PostgreSQL locks serialize
owner decisions and effect CAS across processes. SQLite's explicit write transactions
exist only for selected local development/tests. Ordered Alembic migrations create
the journal and worker indexes. Migration-local schema definitions are frozen;
startup verifies table/column/type/key/index readiness without mutating the database.
Unknown, incomplete and unversioned nonempty databases are rejected.

The durable tables cover identities, credential hashes, reviewer groups, grants,
resource bindings, schemas, policies, actions, decisions, holds, provider instances
and mappings, SDK links, delivery/outcome outboxes, verified notification inbox,
resolution intents, effect claims, execution receipts, decision feed/checkpoints,
evidence pins and audits. The outbox is not a second SDK tool dispatcher.
