# Policy, review and execution contracts

## Public action contract

`contracts/interop_v1.py` is the frozen shared integration starter. Authorization owns it; observer
receives the identical copy. Publish a lightweight distribution with schemas and golden fixtures.
Every operation has registered typed arguments; generic payload is accepted only after schema
lookup/digest validation. Field descriptions make actions understandable, not authorized.

ActionEnvelope binds owner/principal/role, SDK/trial causality, kind, exact target/environment,
expected target revision, validated arguments/schema, candidate digest/evidence, policy revision
and review deadline. Server authenticates and overwrites/rejects forged identity claims. Canonical
bytes are retained and hashed at submission; reviewers see a rendering of those same bytes.
Secrets are represented by trusted handles. Preview links are authorized and cannot substitute
different code/report bytes later. Candidate promotion needs candidate digest, target revision
and evidence; add action-specific validators for all other important operations.

Decisions contain immutable ID, action digest, terminal outcome, authenticated decider, timestamp,
reason, provider reference and optional execution_not_after. `verify_decision_binding` is only an
integrity helper: it DOES NOT authenticate a decision, check revocation/time-now, or claim execution.

## Three distinct controls

1. Permission: can this principal request/execute this operation on this resource now?
2. Policy/review: does this exact proposal require approval, and was it approved?
3. Effect claim: has an authorized executor atomically reserved this specific execution attempt?

All three are required where configured. Approval cannot override OS/network/database permissions.
An agent cannot choose its own role, owner, reviewer, provider or policy revision by tool arguments.
Policy registration is a trusted administrative action. Default unknown action/schema is deny.
Policy outage/exception is block; a review service outage never implies allow.

## Policy model

Policy revision is immutable, rules ordered/deterministic and auditable. Conditions use a declared
bounded expression model over typed facts (action kind, owner/project, purpose, resource class,
target environment, argument bounds and current grants); never eval Python/model-produced code.
Result: deny(reason), allow(reason, explicit constraints), or review(reviewer group, reason,
deadline semantics). Conflicting rules use documented precedence, e.g. explicit deny first.

Policy records who can request, review, claim, cancel, inspect evidence and administer. Separate
requester from reviewer for production promotion by default. Reviewers authenticate to server;
email/Telegram/display names are not identity proof. A generic service role does not automatically
have human-review privileges. Include policy revision in audit and re-evaluate current grants at dispatch.

## Local review lifecycle

Request: pending -> approved/denied/cancelled/expired. Expired only applies when an explicit finite
deadline exists. With null deadline, scheduler never transitions due to age. Reminders/escalations
can be configured without changing rights or auto-approving. Human can respond after a server restart.
Decision uses expected revision/action digest; first terminal decision wins. Same decision idempotent,
opposite decision 409. A correction creates a superseding new request, not history mutation.

Reviewer edits to arguments are a NEW proposal with new digest and binding; never approve one
payload and execute another. Cancellation races approval under row lock/CAS. If approval is already
terminal, request cancellation is not revocation of an effect already executed. Track independent
execution hold/revocation state; current grants can prevent unstarted work without rewriting decision.

## Claims and external effects

Execution state is separate: not_started -> claimed -> succeeded/failed/uncertain/blocked.
Claim requires approved bound action, current authorized executor, no cancellation/hold, target CAS,
required evidence, execution_not_after check and one execution identity. Same execution ID replay
returns original claim; another ID conflicts. Keep durable intent before effect.

Provider consumption (AAP) is an additional pre-dispatch requirement, not the external effect itself.
An interrupted claim/consume sequence is reconciled. If consumption succeeded but outcome isn't
known, do not mint a new attempt. Host effect idempotency and receipts establish whether execution
started; an expired consume replay is not permission to start a previously unstarted action late.

Use a one-use claim receipt or server-side claim lookup, bound to action and destination. Hashes
and raw request IDs are not bearer permission. If using signed receipts, define issuer/audience,
algorithm/key rotation, nonce and replay checks; initial implementation may use authenticated
online lookup to avoid inventing a token protocol. Policy revocation checked again by executor.

After dispatch, cancellation cannot promise rollback. Unknown tool or deploy outcome is uncertain;
operator/provider reconciliation is required. Failure before effect can be safely blocked/retried
under the same attempt only when executor proves it never started. Never claim generic exactly-once.

## Evidence, retention and isolation

Pending review retains canonical action, schema, policy revision, preview/diff, candidate and
evaluation artifacts. Authorization stores references and coordinates pins with observer/Harness;
cross-service pin acquisition is journaled/reconciled. No review displays inaccessible evidence as
if verified. Missing evidence blocks production approval/claim. Removal requires explicit retention
policy; unlimited wait means pending actions cannot be age-GC'd silently.

Trial auto-allow policy is limited to authenticated test environment resources. role=evaluation_trial
does not grant production access; resource identity and target namespaces must match trusted host
records. Observer tool use has a separate budget/permission profile. No authorization model needs
to invoke another observer or inference process, preventing unnecessary recursive dependencies.
