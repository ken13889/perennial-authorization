# Authorization stack scope and architecture

## Purpose

Provide a reusable decision/review service and Python adapters for application tools, observer
candidate promotion and Harness operations. A decision identifies the exact action approved;
only the executor with current permissions may perform it. Human review can wait indefinitely.
Automatic experimentation may proceed under configured test policy, but production activation
requires explicit approval of the exact candidate/evidence/destination.

The authorization stack has no dependency on observer internals. It accepts generic registered
action contracts; observer is one client. Continuum adapter is optional. Core runs without model
inference or GEPA, and should remain deterministic. Do not use a model to authenticate reviewers
or grant access. Optional advisory risk explanations must not become authoritative policy.

## Existing facilities to reuse

Continuum supplies ToolHooks, ToolDecision allow/deny/defer, stable execution keys and deterministic
authorization request IDs, durable pending authorization, resolution receipts, owner/System scopes,
run transitions, cancellation and audit events. Harness plan supplies authenticated actors, tool
grants, execution gateway, operation effect fencing, review/promotion gates and immutable bindings.
This project supplies cross-application action policy, reviewer routing, durable integration and
adapter implementations. Never create a second SDK dispatcher, reimplement its pending tools, or
treat a review UI as a sandbox/security boundary.

## Provider choice and evidence

Prior suggestion favored AAP + withHuman. Current copied OpenAPI confirms required finite
CreateApprovalRequest.timeout, deadline_at and approved decision.expires_at. That is incompatible
with unlimited human wait as the default. Thus:

1. Implement a local durable review provider with review_deadline=null as the default.
2. Expose ApprovalProvider so external providers remain interchangeable by capability.
3. Implement optional AAP adapter against copied official contract, withHuman first backend tested.
4. Require explicit finite-window selection for AAP. Unsupported capability is a visible error,
   not an automatic provider switch. Local review is a selected supported provider, not a legacy fallback.
5. Impri/AgentGate can be added later through the same interface after contract/security tests.
   Airlock adds another MCP gateway and is not required alongside Harness's existing gateway.

Snapshot exact upstream versions/licenses under references/external and include protocol capability
checks. No dependency on provider marketing claims of exactly-once; our effects reconciliation applies.

## Required capabilities

- Owner/project/role-scoped policy, explicit resource permissions and action schema registration.
- allow, deny or human-review decision with exact bound arguments and retained evidence.
- Review UI or minimal authenticated API/CLI with readable exact action, diffs, evaluation results,
  destination and policy reason. A functional local review path is required in the initial release.
- Unlimited pending reviews; no auto-approval on timeout, disconnect, expiry or provider failure.
- Stable idempotency, immutable decisions, CAS, authenticated callbacks and polling reconciliation.
- Current permission/revocation and target revision checks at effect dispatch, not only proposal.
- Separate request review lifecycle, SDK lifecycle and effect execution lifecycle.
- Optional external providers and notification channels. Messages go only through explicitly
  configured channels/recipients; service setup does not send unsolicited notifications by itself.
- Candidate review pins and action digest across code/evidence/source/destination changes.
- Auditable outcomes, uncertainty and recovery; independent ordered tested DB migrations.

## Production source layout

```
src/continuum_authorization/
  contracts/       # action, policy, review, decision, claim, provider schemas
  policies/        # deterministic rules + trusted permission integration
  reviews/         # local nonexpiring queue + review service
  providers/       # selected local/AAP adapters, capability checks
  claims/          # effect intents, consume/reconciliation, execution reports
  adapters/        # Continuum hook + dispatch guard; Harness effect adapter
  persistence/    # SQLAlchemy repos and Alembic migrations
  notifications/  # optional delivery outbox, never authority
  api/ cli/ ui/   # authenticated thin facades
  workers/        # deliveries, resolutions, polling, reconciliation
```

Python >=3.12, Pydantic v2, PostgreSQL/psycopg + SQLAlchemy async, Alembic, httpx.
FastAPI/Typer for interfaces. Lock tested versions; pin optional AAP SDK if used, or implement
HTTP directly from OpenAPI. HMAC verification follows the exact upstream version, not a guessed
generic signing scheme. Continuum remains an optional adapter extra.
