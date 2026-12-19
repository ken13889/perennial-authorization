# Build phases, tests and acceptance

## Implementation agent constraints

Build independent project draft. Do not modify supplied SDK reference source. Preserve shared
INTEGRATION.md and interop_v1 models/fixtures; propose coordinated changes explicitly. Observer
internals are unavailable and unnecessary: build a contract fake client. Harness is plan-only;
provide adapter Protocols and fake effect executor. No actual production actions or notifications.

## Phase 0 — contracts and local policy

Publish lightweight contracts, JSON Schemas, canonical fixtures, typed API errors and server models.
Implement deterministic policy decisions with registered schema validation and trusted identity.
Define role/scopes for service, executor, reviewer, admin. Unit tests cover forged actor/owner,
unknown kind, schema digest mismatch, changed idempotency payload and payload preview consistency.

Exit: observer can submit shared fixture and get a typed pending action from a local test server.
No dependency on SDK/GEPA/withHuman for core policy tests.

## Phase 1 — durable nonexpiring local review

Implement PostgreSQL migrations, actions/decisions/CAS/outbox, reviewer API/CLI and minimal UI or
complete documented authenticated reviewer flow. Pending review survives restart and arbitrarily
advanced test clock. Reminders do not expire or approve. Separate action hold/revocation from
immutable review decision. Evidence retention/link authorization integrated through Protocols.

Exit: authenticated user reviews exact candidate promotion evidence after restart; conflicting
decision fails; edited arguments require new action; deadline null remains pending indefinitely.

## Phase 2 — claims and host effect guards

Implement one-attempt claim, current permission lookup, target CAS, execution-start validity,
intent/receipt journal and reconciliation. Fake host executor counts actual effects and can crash
before/after effect. Claims don't impersonate resource access rights. Every direct API/CLI/tool
path to protected effect passes same operation guard.

Exit: concurrent claim race produces at most one allowed attempt; changed digest/target or revoked
grant blocks. Unknown result enters uncertain. No automatic rerun after lost acknowledgement.

## Phase 3 — Perennial adapter

Implement nonblocking ToolHooks bridge, SDK links, outbox worker, early-decision reconciliation,
public scope resolution and host wakeup. Integrate dispatch guard with real SDK tool executor,
including background/pending tools and completion authorization. Add local-policy hook composition
and explicit profile revision/partition behavior. Use copied SDK fake-model tests as foundation.

Exit: fake model requests tool -> SDK waiting_authorization -> process restart -> local review ->
resolve -> scheduler resumes -> guarded effect -> one result in transcript. Opposite/late decisions
do not mutate terminal state. Tool arguments equal reviewed canonical values.

## Phase 4 — optional AAP / withHuman

Use official copied OpenAPI and pin tested provider/client version. Implement instance/request mapping,
finite deadline capability enforcement, authenticated fetch/cancel/consume/outcome, raw-body Standard
Webhooks verification, polling and retry handling. External provider integration tests use disposable
self-hosted withHuman if available; otherwise clearly distinguish contract tests from live integration.

Exit: default nonexpiring action is refused for AAP before submission. Explicit finite request can
pause/restart/resume; signature replay fails; notification loss recovered by polling; approved call
does not start after expires_at; same consume retry returns same attempt without duplicate effect.

## Phase 5 — observer integration and release

Build contract-only fake observer producing candidate.promote action and consuming decision feed.
Joint test when real observer available; test immutable artifact pins, source changes, target drift,
schema migrations and rollback requests. Ship deploy/recovery guide and identity backend configuration.

Exit: test candidate proposal -> indefinite pending review -> approval -> one host effect -> receipt.
No production activation simply because experiment evaluation passed. Authorization outage blocks
promotion while observer capture/evaluation continue where policy permits.

## Required fault scenarios

| Scenario | Expected result |
|---|---|
| Forged owner/role/reviewer in body | Transport-derived identity rejects request |
| Same key different action bytes | 409, original unchanged |
| Reviewer sees preview different from action | Test fails; preview must derive canonical data |
| Concurrent approve/deny | One terminal outcome; opposite conflicts |
| Local pending clock advances a year | Still pending with null deadline |
| AAP selected with unlimited request | Explicit unsupported capability, no upstream request |
| Decision before SDK commits defer | Retained resolution intent retries when row exists |
| Hook local commit then timeout/crash | Orphan reconciliation, no unrelated authorization |
| SDK resolve succeeded, worker died | Same decision replay accepted as duplicate |
| SDK run cancelled before decision | late_ignored/no resurrection/no effect |
| Grant revoked after SDK resolution | Executor blocks despite stored allow |
| Approved AAP expires before dispatch | No consume/effect; explicit new review needed |
| Consume response lost | Reconcile same attempt, never create random new key |
| Two dispatchers claim same action | One execution ID wins; other blocked |
| Effect acknowledgement lost | uncertain; reconcile, no blind rerun |
| Signed callback body/header altered | Rejected before applying decision |
| Duplicate/old callback | Dedup or replay rejection; fetch authoritative state |
| Callback reaches wrong owner/instance | Rejected; no cross-tenant lookup |
| Reviewer edits action arguments | New proposal/digest/review required |
| Candidate/report/target changes | Existing approval cannot bind new action |
| Pending evidence removed | Pin prevents deletion or claim blocks with visible gap |
| External provider down | Local state preserved, required effects blocked |
| Policy callback raises | Fail closed; no allow fallback |
| Observer role targets production | Test-only grants do not authorize production |
| SDK/profile change with pending approval | No silent binding reassignment |

## Required deliverables

Source, versioned schemas/contracts, dependency lock, migrations, policy/reviewer/claim APIs,
functional local review path, Perennial adapter and guarded executor example, AAP optional adapter,
test fixtures and fake observer/Harness, contract and concurrency tests, OpenAPI, deployment profiles,
credentials/rotation/recovery docs, requirement traceability and validation results. Distinguish
implemented features, unsupported provider capabilities and tests not run due to environment.
