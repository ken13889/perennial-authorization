# Frozen cross-project integration baseline, version 1.0

This document and `contracts/interop_v1.py` are identical in both handoffs. The authorization
implementer owns the public wire package, proposed name `continuum-authorization-contracts`.
The observer consumes that lightweight package or its JSON Schema over HTTP; it does not
import the authorization server. Neither project requires the other to start. A local fake
approval provider is acceptable only in explicitly selected test mode, never as an outage fallback.

## Normative ownership

| Concern | Authority |
|---|---|
| SDK transcript, execution key, pending tool/approval state | Continuum SDK database |
| Experiment, candidate, trial, snapshot associations, scores | Observer database |
| Actual environment bytes and lifecycle | Registered host providers / Harness |
| Approval action bytes, reviewer decisions, effect claims | Authorization database |
| Actual access, credentials, network and target revision | Harness gateway / effect executor |
| Inference and audit export | SDK + explicitly authorized host capture |

No project writes another project's private tables. All have independent ordered migrations.
Continuum starts at the copied head revision 22, with supported migrations from 19; never
drop/recreate a durable SDK database. Provider-managed restored databases may run explicitly
declared/tested migrations only on disposable copies. Reject unknown/incomplete schemas before mutation.

## Wire package and interoperability

Use Python >=3.12, Pydantic v2, JSON objects, explicit string schema version, UTC timestamps,
SHA-256 lowercase hex without `sha256:` prefix in contract fields. IDs are opaque namespaced
strings. `RunLink.environment_id` is mandatory because SDK IDs can repeat in independent DB restores.
Immutable models are shallow-frozen: serialize/copy nested data at persistence and hashing boundaries.
Registered JSON Schemas must be object schemas, forbid extras, describe each field, resolve all
refs locally, and be persisted by digest. Registration is trusted host work, never arbitrary model imports.

The supplied digest function defines `python-json-v1` canonical UTF-8 bytes for v1 Python
implementations. It is NOT RFC8785, a signature, or proof of authority. Store canonical bytes;
do not accept a supplied digest without recomputing. Both agents must emit the identical
golden fixtures. Future cross-language canonicalization is a new explicit contract version.
Review previews are derived from those bytes, not independent descriptions that can misstate actions.

`ActionEnvelope` is our local integration contract, NOT AAP's HTTP request object. The AAP
adapter maps it to the downloaded official OpenAPI; do not invent AAP endpoints/claim tokens.
Approval service mapping MUST retain the full action digest and owner scope in trusted storage.
The copied AAP v1 OpenAPI REQUIRES finite CreateApprovalRequest.timeout and deadline_at, and
approved decisions require expires_at. Therefore the built-in local review provider is the default
for unlimited requests. AAP/withHuman is an explicit finite-window optional provider. Do not renew
expired AAP requests invisibly or translate timeout into approval. execution_not_after is distinct
from review_deadline and must be checked at claim/dispatch; binding helper alone does not do this.

## Consumer-to-authorization HTTP contract (implement in authorization)

- `POST /v1/actions`: canonical ActionEnvelope body; Idempotency-Key required. Same owner,
  request ID/key and digest returns original receipt; changed content is 409. Request actor/owner
  are checked against transport identity, never trusted just because supplied in JSON.
- `GET /v1/actions/{request_id}`: authorized receipt with action digest, state (`pending` or
  terminal), revision, optional immutable ApprovalDecision, execution status, review URL.
- `POST /v1/actions/{request_id}/decision`: human/service reviewer endpoint; typed approve/deny,
  expected revision, digest, reason; reviewer identity is server-derived. Restricted by policy.
- `POST /v1/actions/{request_id}/cancel`: requester/admin cancellation with expected revision.
- `GET /v1/reviews`: one bounded, oldest-first `ActionPage` slice with `limit`, opaque `after`
  keyset continuation and an optional `scan_budget` (bounded by 5000). A reviewer authorized only
  for later rows advances through pages; the server never materializes the entire queue. An empty
  `items` list with a non-null cursor is a normal scan slice, not an exhausted queue. A cursor is a
  scan position, not an authorization snapshot: permissions gained for already scanned rows become
  visible on a fresh traversal, and pending rows removed during pagination simply disappear.
- `POST /v1/actions/{request_id}/claim`: executor-only compare-and-set; request digest,
  target revision, execution ID; returns typed claim receipt. Repeated same execution is idempotent;
  different execution loses. Never grants direct resource permissions.
- `POST /v1/actions/{request_id}/dispatch`: executor-only start of the exact claimed attempt.
  Returns typed `DispatchStartReceipt` (`request_id`, `execution_id`, `action_sha256`,
  `dispatch_fence`, `started_at`). The fence is a durable operation identity, not a bearer token.
  A second dispatch for the same attempt returns 409 `dispatch_already_started`; recovery inspects
  the existing host attempt and never allocates a new execution identity.
- `POST /v1/actions/{request_id}/execution`: executor-only ExecutionReceipt. Duplicate identical
  terminal receipt is idempotent; conflicting result is audited/rejected. `uncertain` blocks retry.
  A succeeded/failed report is refused until the durable dispatch-start intent exists.
- `POST /v1/admin/actions/{request_id}/reconcile`: **operator-only** proof-backed recovery for a
  started, uncertain attempt. Requires a separately authorized recovery identity, never the
  executor credential. Replaying the identical terminal receipt and immutable host proof returns the
  retained outcome; a different outcome or proof is a conflict. It never grants another attempt.
- `GET /v1/capabilities`: typed ProviderCapabilities. `supports_nonexpiring_review=true` is required
  for default unlimited requests. Never silently substitute a finite upstream timeout.
- `GET /v1/decisions?after=opaque&limit=N`: owner-scoped durable reconciliation feed with
  next cursor. Notifications only signal that a decision may exist; authenticated GET is authoritative.

Use 401 unauthenticated, 403 unauthorized, 404 inaccessible/not found, 409 CAS/idempotency conflict,
422 invalid model/unsupported capability. Standard error: `{code,message,operation_id,retryable}`;
never put secrets, SQL, raw exceptions or stack traces in errors. Versioned response models and
OpenAPI are acceptance deliverables; the contract starter intentionally does not implement HTTP.

## Candidate promotion sequence

1. Observer freezes candidate manifest, source/built digests, evaluator revision, all evidence,
   destination and expected deployed revision. It holds retention pins and submits candidate.promote.
2. Authorization persists exact action bytes and pending request, optionally sends to external
   provider. Automatic experiments do not imply automatic production activation.
3. Reviewer makes an authenticated decision. Unlimited waiting releases inference/worker leases;
   no request timeout implies consent. Network request timeouts and worker leases remain finite.
4. Observer consumes decisions idempotently via feed/polling, verifies action binding, and
   schedules a host promotion operation. Observer itself has no blanket production credentials.
5. Executor rechecks current policy, revocations, destination, evidence, target CAS and candidate
   digest; claims the action, obtains the typed dispatch-start receipt, and hands that fence to the
   actual host operation boundary. Exactly one trusted host adapter (the SDK `ContinuumBridge`
   in-process or `OperationGuard` plus a remote client out-of-process) owns `/dispatch`; a review
   client never dispatches for the requester.
6. Host executes with the supplied fence and its own idempotency controls, records receipt, reports
   result. The requester and executor use separate least-privilege transports; credential reuse,
   wrong-role and cross-owner routing fail closed. A lost start acknowledgement is discovered by
   inspecting the original attempt, never by rerunning with a new execution identity.
   Approval is not exactly-once external execution; lost acknowledgements enter reconciliation.
7. If the host outcome is unknown, the executor reports `uncertain` and stops. A distinct operator
   with recovery authority inspects the host operation journal, then records the terminal outcome
   and immutable proof (`artifact_id` plus SHA-256) through the admin reconcile route. The operator
   handoff is restartable: repeating the same receipt/proof returns the retained result. The
   original execution identity, uncertain report and audit history remain; ordinary executor
   credentials cannot perform recovery.
8. Wrong revision, changed candidate or edited arguments require a new action and review. Never
   rebind an approval or mutate the approved manifest. Rollback is a separately authorized action.

## Public provider protocols

`ApprovalProvider` covers capabilities, submission, authorized reads, cancellation and claim/report
compatibility. It is **not** sufficient to execute an effect. A complete effect provider also
implements `EffectExecutionProvider`: `claim(context, request_id, request)`,
`start_dispatch(context, request_id, request) -> DispatchStartReceipt`, and `report_execution`.
Every call carries the resolved request ID explicitly; implementations must reject a receipt whose
request ID, execution ID, digest or non-empty fence differs from the requested attempt. A provider
that omits dispatch start cannot be presented as a complete effect provider.

`ReconciliationProvider` is a separate, privileged surface (`reconcile_execution(context, receipt,
proof)`). Service-shaped adapters bridge the same operations by binding an owner and transport and
accepting the request ID explicitly, as `adapters.remote.RemoteAuthorizationClient` does. Its
constructor takes separate requester, executor and recovery HTTP transports. Canonical golden bytes
and frozen JSON schemas remain authoritative.

## Continuum deferred tool sequence (implement in authorization adapter)

Use copied `hooks.py`, `control.py`, `sdk.py`, `scopes.py`, `lifecycle.py` as current truth.
`ToolHooks.before_tool(ToolRequest) -> ToolDecision` is bounded (default 5 seconds). It may make
a small durable local journal write, return `ToolDecision.defer(metadata=...)`, then let a worker
submit remote review requests. No human wait, snapshot copy or remote long poll belongs in this hook.

Stable key: `(environment_id, owner_id, execution_key, authorization_request_id)`.
The SDK supplies `ToolRequest.authorization_request_id` deterministically. Include the exact tool,
validated arguments, tool implementation binding, target and trusted identity in our ActionEnvelope.
The host adapter must enrich ToolRequest with target/policy metadata from trusted configuration.

Critical race: external decision may precede the SDK's committed deferral. Keep a durable resolution
intent and retry `scope.resolve_authorization(conversation_id, sdk_authorization_request_id,
"allow"|"deny", decided_by=..., reason=...)` only after the pending row exists. UnknownAuthorization
before that is not permission to discard the decision. SDK same decision is duplicate, opposite
decision conflicts, cancellation can yield late_ignored. Never resurrect cancelled work.
Reconcile orphan local requests if the hook committed locally then SDK never deferred (timeout/crash).

SDK resolution queues work, it does not execute it; the trusted host scheduler uses `list_runnable`
and `resume` for the correct immutable partition. Recheck permissions at the executor even after
an SDK allow; the SDK may use the persisted decision without calling before_tool again.
Do NOT nest an AAP Gate executor around the SDK tool dispatcher; the SDK owns execution lifecycle.

## SDK ingestion and context

Public global feed is `sdk.as_system().read_all_events(after=opaque_cursor, kinds=..., limit=500,
partition=ALL_PARTITIONS)` only for a trusted cross-partition bridge. Default reads stay partitioned.
Use `AgentSDK(..., operator_only=True)` for operator tooling; it does not execute turns.
GlobalEventPage has events, next_cursor, coverage (complete/from_now), blocked_event_age_seconds.
Dedup by event.uid; persist bridge output plus cursor in one observer transaction. Export to Opik
through the observer's outbox. Never treat sequence as a global cursor. Handle EventCursorExpired
explicitly; full history cannot be invented from a from_now feed.

Prompts/tool contents are NOT in SDK events/OTel. `GenerationHooks.before_generation` exposes a
detached effective request including messages, tools and provider options; explicit capture is
needed if exact request context is required. Such hooks are bounded and not reliable outboxes.
Host recording functions with durable acknowledgements establish required capture boundaries.
SDK history is useful but does not alone guarantee retention or exact wire request reproduction.
UsageRecord is physical-attempt usage; null provider counts remain null, never zero or estimates.

## Profile and isolation rules

SDK tools/prompts/endpoints/configuration are immutable per registration. New semantics for hooks,
callbacks, routing or clients require a new `profile_revision` and partition. Do not reuse baseline
partition for candidate semantics. SDK `reconfigure_partition` requires clean idle state and source
fingerprint checks; arbitrary pending executions cannot be transplanted. Forking shares history
within an SDK store, not an isolated sandbox. Restore to distinct trial databases/resource namespaces.

Trusted role registry maps environment/conversation to purpose and experiment lineage. ExecutionIdentity
has only the copied defined fields; do not invent a role field in it. Use authenticated host records
and hook closure/context lookup. GenerationRequest does not contain ExecutionIdentity; look up trusted
purpose via environment/conversation/run. Exclude observer and evaluator lineage from auto-triggering,
enforce generation-depth budgets and dedup trigger keys. Record all roles for audit.

## Joint release acceptance

Both agents independently run the supplied contract tests, preserve schema/digest fixtures, and build
fake counterpart integrations. Joint test: original observation -> isolated baseline/candidate ->
nonexpiring approval -> signed/authenticated notification or polling -> one claimed host effect ->
receipt. Inject duplicates, early decisions, cancellations, worker crashes, network outages, SDK
epoch changes, schema incompatibility, target drift, and production-endpoint attempts. No automatic
production effect, lost pending review, duplicate dispatch, or silent history gap is acceptable.
