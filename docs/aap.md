# Local and AAP approval providers

The default provider is the local durable review queue. A local action with
`review_deadline: null` remains pending indefinitely. Provider outages, abandoned
HTTP connections, reminders, process restarts, worker lease expiry and callback
replay windows do not approve an action or expire its human review.

`LocalProvider` implements the shared `ApprovalProvider` protocol through the same
`AuthorizationService` and database used by the API. It creates no competing queue
or dispatcher. Provider `OperationContext` objects are trusted internal inputs;
public HTTP clients authenticate through the API and cannot assert their authority
by supplying an actor object.

## Pinned AAP contract

The optional HTTP adapter implements Agent Approval Protocol **1.0.0**, using the
exact official OpenAPI snapshot supplied with the handoff:

- Upstream source: <https://agentapprovalprotocol.io/openapi.yaml>.
- Snapshot SHA-256: `8d44a5591b16321192e398606d50da6476636cf2d453244f00279a9f9c3fca58`.
- Included source: `src/continuum_authorization/providers/aap_openapi.yaml`.
- Included upstream license: `src/continuum_authorization/providers/AAP-LICENSE.txt`.
- Transport: locked `httpx`; no third-party AAP SDK is required.

A contract correction is necessary: the numbered handoff prose mentions
`POST /v1/requests/{id}/cancel`, but its authoritative OpenAPI defines cancellation
as **`DELETE /v1/requests/{id}`**. This implementation follows the supplied OpenAPI.
The frozen local `/v1/actions/{request_id}/cancel` API is unchanged.

AAP requires a positive finite timeout for review, an immutable `deadline_at`, and
an approved decision's `expires_at`. Its capabilities therefore explicitly report
`supports_nonexpiring_review: false`. A null local review deadline is rejected
before any upstream request or provider journal insertion. The adapter does not
invent a large timeout, renew an approval, silently switch providers, or call an
external service during configuration.

### Exact proposal mapping

| Local object | Official AAP representation |
| --- | --- |
| `action_kind` | `tool` |
| Complete canonical `ActionEnvelope` | `arguments`, including the original exact `payload`, destination, target revision, policy, candidate, evidence and run binding |
| Local request/owner IDs and full action digest | Advisory `context`; trusted authority remains the local database |
| Explicit `review_deadline` | Positive whole seconds in `timeout`, computed once and durably retained |
| Provider request UUID | Owner/instance-scoped durable `ProviderRequest.upstream_request_id` |
| Approved decision `expires_at` | Local immutable `ApprovalDecision.execution_not_after` |
| `POST /consume` response | Retained consumption proof for the same local execution ID and idempotency key |
| Known succeeded/failed receipt | Official `POST /outcome` body |
| Uncertain or blocked execution | Retained locally; never misreported as an upstream failure |

Using the full action as AAP arguments makes the target and evidence visible in the
proposal being approved. The adapter executes only the original payload through
the host guard. Runtime context is not authentication. `decided_by` identifies the
configured AAP instance because this AAP version does not supply a cryptographically
verifiable individual reviewer identity. It does not pretend to have authenticated
a named human absent from the upstream protocol.

Every fetched response is validated against strict Pydantic upstream models and
the retained exact create body. Request identity, tool, arguments, optional fields,
timeout, context, creation/deadline timestamps and terminal decisions cannot change.
UUIDs and UTC `Z` timestamps follow the official schema. Extra properties, absent
approval expiry and explicit nulls where the schema requires omission are rejected.

## Trusted registration and credentials

Provider registration is administrative. Persist the owner, provider ID, upstream
instance UUID, HTTPS base URL, capabilities, and a **credential reference**. Store
actual secrets in the host's secret manager. Never place credentials in model tool
arguments, action manifests, logs or audit metadata.

`ProviderRuntime.load_registered(secret_resolver)` loads those exact records and
resolves credentials through an injected asynchronous `SecretResolver.resolve`.
This operation does not provision an instance, send a notification, or call AAP.
Unknown references put only that external provider into a visible configuration hold. The API and explicitly selected local reviews remain available. `ProviderRuntime.health(owner_id)` exposes safe configured/enabled/load-error and poll-error indicators without probing the network or exposing secrets. An instance or base URL change blocks
pending approvals instead of rebinding them. Credential rotation may keep the same
instance and pending action bindings; reload trusted runtime configuration after
updating a reference. Disabling the provider blocks both new claims and already
consumed claims at dispatch.

`AAPClient` exposes the actual provisioning/read/update/delete instance endpoints
with a separate provisioner credential. Instance credentials cannot be passed as
provisioner credentials. Provisioning and update idempotency keys must be stable
across retries and their returned secret must be written directly to the configured
secret store. Credentials returned by provisioning are `SecretStr` values and are
excluded from object representations.

Example runtime construction for an already registered instance:

```python
from uuid import UUID
from continuum_authorization.providers import (
    AAPBinding, AAPClient, AAPProvider, ProviderJournal, ProviderRuntime,
)

runtime = ProviderRuntime(service, database)
provider = AAPProvider(
    AAPBinding(owner_id, "withhuman", UUID(upstream_instance_id)),
    AAPClient(configured_https_base_url, instance_credential),
    ProviderJournal(database),
    confirm_consumption=service.confirm_provider_consumption,
)
runtime.register(provider, credential_ref=instance_credential_reference)
```

Core registration must already bind that owner/provider pair to the same instance,
base URL and declared capabilities. The runtime verifies the live local record on
every routing operation. Production requires HTTPS; HTTP is supported only with
an explicit development option for a disposable provider. Redirects, automatic
proxy discovery and unbounded HTTP waits are disabled.

## Durable delivery, polling and callbacks

The local submit transaction creates a `provider.submit` outbox intent. A worker
calls `ProviderRuntime.submit_action`. The provider journal commits its exact
upstream body and stable key before network I/O. A dropped response retries those
same bytes and key. Cancellation before any durable provider intent makes no external request. Cancellation racing an in-flight creation is rechecked after the response and cancels the same mapped request; a lost create acknowledgement is recovered under the original key before cancellation. A late external approval never resurrects a cancelled local action. If the immutable local deadline passes before submission is
acknowledged, creation is blocked for explicit reconciliation; the adapter does
not create a new late review merely to discover an old one.

Polling remains authoritative even when callbacks are configured.
`poll_owner(owner_id, provider_id)` queries mappings for locally pending actions,
fetches their authenticated current state and applies an immutable local decision.
Rows already terminal locally do not occupy the polling batch. Polling failures persist their attempt count, safe error code and next eligible time. Transient failures use bounded exponential backoff and honor a longer `Retry-After`. A permanent authentication, binding or conflict error holds that request until an authenticated administrator calls `runtime.retry_poll(principal, request_id, reason)` after correcting the cause. That operation audits the reason and resets technical polling only; it cannot change a decision, claim or effect. A crash after
upstream fetch but before applying the local decision is recovered by polling.

Callbacks use a configured UUID route that maps to exactly one owner, provider,
registration and instance. No owner or credential is chosen from the incoming
body. Install `CallbackRegistration` with the expected signing secret before
requesting upstream webhook verification. Before instance creation, a registration
without an instance may answer only a signed `webhook.verification` challenge.
Activate it against the verified instance before accepting `request.resolved`.

The verifier follows the pinned Standard Webhooks v1 contract exactly:

1. Bound the raw body and authentication headers.
2. Decode a locally configured `whsec_` secret containing exactly 32 canonical
   base64 bytes.
3. Verify HMAC-SHA256 over `webhook-id + '.' + webhook-timestamp + '.' + raw_body`.
4. Accept a valid `v1,` signature among space-separated values using constant-time
   comparison. Never select a secret supplied by the message.
5. Reject attempt timestamps more than five minutes in either direction from the
   receiver clock, duplicate authentication headers, mismatched body/header IDs,
   unknown registrations and wrong instances.
6. Validate the payload only after signature verification.
7. Commit the inbox record and its `aap.notification` outbox intent in one local
   transaction before returning success. Exact duplicates receive success; changed
   bytes under a retained notification ID conflict.

Verification responses must return **HTTP 200** with the exact challenge. Resolved
notifications may return any 2xx after durable receipt. They are pointers only:
`process_notification(owner_id, provider_id, notification_id)` fetches the current
request using the creating instance credential before applying a decision. An
early callback whose local upstream mapping has not committed is retained and
retries through the leased outbox. Missing callbacks are recovered by polling.

During signing-key rotation, configure both active and retiring keys temporarily
(up to three). Remove old keys after the relevant delivery/replay grace period.
Retain notification dedup records for at least the upstream eight-day coverage
window; this implementation does not age-delete those records. A callback replay
window is independent of the human review window.

## Execution and crash recovery

The host first creates the local action claim. An AAP claim remains `prepared`
until the provider consumption is acknowledged. `prepare_execution` stores the
execution ID and a stable consume key before calling the official empty-body
`POST /v1/requests/{id}/consume`. Another execution ID cannot replace that intent.
A transport failure is recorded as `consume_uncertain`; retry uses the same key.

The host guard must use `runtime.prepare_for_guard` for every AAP-backed start,
including a previously consumed claim. It authenticated-fetches the latest
request, consumes with the retained key, rechecks expiry, and confirms consumption
to the core. `runtime.assert_for_guard` provides the final authenticated fetch for
an API whose claim and dispatch calls are separate. A provider outage or revoked
credential blocks the effect even if an old consume receipt is retained.

An upstream same-key consume replay can succeed after `expires_at`. That is only
reconciliation evidence. The adapter checks the actual current clock again after
consume and immediately before dispatch; it cannot use that replay to start late.
Core checks grants, holds, immutable action digest, target revision, provider
configuration and expiry again at the durable start fence. The host then performs
its own permission check and atomic target compare-and-set at the actual effect.

After an effect might have started, do not infer failure from a lost response.
Retain `uncertain`, inspect the existing host execution identity and reconcile its
receipt. `reconcile_consumption` can recover proof with the same key but never
starts an effect or grants permission to repeat it. Uncertain receipts are not
reported as AAP `failed`, because that could hide an effect which already happened.

## withHuman deployment and validation boundary

The supplied withHuman README names `quay.io/withhuman/bundle`, persistent `/data`
and port 8080. It provides only a `:latest` example, not an immutable tested image
digest. The optional Compose profile therefore requires an operator-supplied,
verified image digest. No live withHuman version or image is claimed as tested.
A deployment must place the service behind TLS, persist and back up its data,
complete the provider's bootstrap/reviewer access setup, isolate credentials from
trial stacks, and explicitly select any notification channels and recipients.
Starting this authorization project sends no unsolicited messages.

Contract tests use `httpx.MockTransport` and disposable authorization databases.
They test official paths and models, finite capability rejection, exact create
replay after restart, changed payload rejection, cancellation races, malformed
responses, credential errors, bounded retries, same-key consume ownership,
consumption acknowledgement loss, execution expiry, blocked/uncertain outcomes,
raw-body signature changes, key rotation, replay rejection, duplicate inbox
receipts, early callbacks and real core/guard integration. They do not prove that
a particular self-hosted withHuman release implements the pinned snapshot.

Before enabling an external deployment, run the same contract scenarios against
your selected disposable instance, including provider-volume restore, provisioner
versus instance permissions, credential revocation, replacement webhook
verification and immutable terminal responses. Record the tested image digest and
protocol digest. Keep local nonexpiring review selected unless an explicitly finite
AAP workflow is appropriate.
