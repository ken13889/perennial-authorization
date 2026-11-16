# Approval providers and AAP adapter

## Provider interface

Async Protocol methods: capabilities, submit(context, ActionEnvelope), fetch(context, provider_ref),
cancel(context, provider_ref), prepare_execution(context, action, execution_id), report_execution.
Requests/results are described Pydantic models. Provider reference is owner-scoped, immutable once
linked, and may include instance UUID plus external request UUID. Polling is mandatory for robust
reconciliation; notifications reduce latency. Authenticated notification support is required before
enabling callbacks. Provider credential never goes into tool arguments, logs or artifacts.

## Default local provider

Stores pending actions in same authorization service DB, authenticates reviewers through configured
identity backend, and records terminal decisions with CAS. No second provider submission needed.
Supports nonexpiring review: review_deadline=None remains pending regardless of age. Optional
explicit finite deadlines are supported for workflows that request them. Local execution_not_after
can be null unless policy explicitly sets it. Service and reviewer processes may restart freely.
Required UI/API shows exact target/environment, source/candidate digest, arguments, evidence links,
policy reason and approve/deny choices. Human questions are likewise not given automatic expiry.

## AAP compatibility finding (must preserve)

Read copied official `references/external/aap-openapi.yaml`, not just upstream README examples.
CreateApprovalRequest requires tool, arguments and positive Duration timeout. ApprovalRequest
requires deadline_at. Approved Decision requires expires_at. An adapter must consume approval before
starting and before that time; polling/idempotent replay doesn't extend it. Thus the adapter declares
supports_nonexpiring_review=false. Selecting AAP for a null review deadline returns an explicit
unsupported capability error before submission. No silent giant timeout or renewal loop.

This does not mean an HTTP request must stay open for the review window. Always use async durable
local records + background delivery, release SDK worker, and reconcile later. Finite provider review
and execution-start time are different from local operation timeout or notification replay window.

## Mapping local contract to official AAP

- Instance provisioning: authenticate provisioner; store instance ID/credential securely; optional
  webhook registration needs verified configured endpoint/secret. Instance credential cannot provision.
- Create request: official POST /v1/requests, instance Bearer credential, Idempotency-Key. Map local
  action kind/tool into tool, exact validated operation arguments into arguments, selected finite
  review window into timeout. Include local action digest/IDs as runtime context but remember
  runtime context does not establish trusted identity; local DB mapping is authority.
- Tool schema: if action arguments include candidate refs, they include exact manifest/evidence
  identities. Ensure displayed proposal covers all semantics; don't send only a friendly title.
- Fetch request: GET /v1/requests/{id}, same creating instance. Verify returned tool/arguments,
  instance mapping, status, deadline and terminal decision before local decision binding.
- Cancellation: POST /v1/requests/{id}/cancel per copied schema. Reconcile terminal races without
  rewriting an approved result into a fictional cancelled review.
- Execution: POST /v1/requests/{id}/consume, empty body, stable attempt Idempotency-Key. Required
  before starting effect. Another attempt/key must fail. Map decision.expires_at to execution_not_after.
- Outcome: POST /v1/requests/{id}/outcome using official succeeded/failed body. Our uncertain state
  may not have an exact upstream enum: keep it locally until reconciled; never report failed merely
  to free an approval that may have produced an effect.

Use official HTTP error schema and Retry-After semantics. Same-key conflicts are permanent evidence
of mismatched content; do not randomize a new key to hide them. Map 401/403 to credential/permission
hold, 409 to explicit domain conflict, transient network/429/5xx to durable bounded-backoff retries
only before known effects. Token/instance deletion can cancel requests; reconcile local SDK linkage.

Do not translate the generic local /v1/actions API names into invented AAP paths. Keep upstream
Pydantic models/generated client separate from local wire models. Pin OpenAPI digest/revision and
contract tests. Current spec timestamps require UTC ending Z and AAP identifiers are UUIDs;
our local namespaced IDs require a durable mapping, not direct substitution into upstream ID fields.

## AAP notification verification

Copied OpenAPI specifies Standard Webhooks v1 HMAC-SHA256. Use configured signing_secret (whsec_
prefix removed then base64-decoded). Signed input is exact webhook-id + '.' + webhook-timestamp +
'.' + raw transmitted body bytes. Header webhook-signature can carry space-separated v1 signatures.
Use constant-time comparison, enforce expected registration/instance, check raw body size, and reject
attempt timestamps outside documented five-minute replay window. Never accept a key from message.
webhook-id equals body.id. Confirm exact key rotation/verification messages in selected official version.

Verify before parsing application payload where practical; persist verified notification/inbox key
before acknowledging 2xx. Duplicate notification is idempotent. Notification is a pointer: fetch
authoritative decision with authenticated API. Webhook delivery freshness is NOT human review expiry.
Polling handles missed/exhausted notifications. Callback URL is configured/allow-listed, not model
supplied; defend SSRF and avoid arbitrary remote signed-secret verification endpoints.

## withHuman deployment

withHuman is an external AAP provider, not code to vendor into our core. Copied README/license give
self-host context. Deploy a pinned image with persistent volume, TLS/reverse proxy, bootstrap and
reviewer access setup. Do not use :latest in reproducible production config. Configure notification
channels only when user selects recipients. Health and recovery tests include volume restore,
credential rotation, provider outage and request/decision retention. No automatic production send
or deployment from this planning package.

## Alternatives and scope control

Impri may suit an inbox/multichannel product, AgentGate a separate policy service, Airlock an MCP
gateway. Their copied upstream README/licenses are context, not compatibility guarantees. Implement
only selected local + AAP provider initially; don't build all adapters speculatively. Each future
provider must prove binding, current dispatch checks, durable async review, cancellation races,
polling/reconciliation and declared deadline semantics before it can be enabled.
