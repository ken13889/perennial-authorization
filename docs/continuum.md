# Continuum and host executor integration

The authorization service is independent of the agent runtime. Its core does not
import Continuum, call an inference endpoint, or write another application's
tables. The optional integration imports the public `continuum_agent` package.
It was validated against `continuum-agent-sdk` 0.1.0 at the supplied source commit
`f680da40857fb7a95deaed5aeab01a1d10a1f5dd`. The supplied SDK source is a test
reference and remains unchanged. Use an independently installed build of that
exact SDK revision when running these examples. No SDK source changes are needed.

## Responsibilities and the integration boundary

| Component | Responsibility |
| --- | --- |
| Continuum | Tool invocation, execution keys, run transitions, pending jobs, cancellation, transcript delivery and recovery |
| Authorization service | Exact action bytes, deterministic policy, immutable review decisions, claims, start intents, independent execution receipts and retry journals |
| `ContinuumBridge` | Trusted action construction, bounded local journaling in `before_tool`, final handler guard and completion binding |
| `ResolutionWorker` | Leased resolution intents and public `resolve_authorization` calls under the original owner scope |
| `SDKRouter` / host scheduler | Exact environment/partition/profile routing and explicit pickup of runnable conversations |
| Host executor / Harness | Current resource access, physical credentials, target CAS, retained effect receipts and resource-level fencing |

Approval is not a sandbox or a credential. Every route to a protected effect,
including a non-agent REST or CLI operation, must reach the same guarded host
operation core. Broad command tools still need restricted operating-system and
network credentials. A tool-name policy cannot constrain arbitrary commands run
with unrestricted host credentials.

## Register exact trusted bindings

Create and persist the requesting principal, executor principal, resource grants,
action schema and immutable policy before running a tool. Transport identity
selects their owner and role; model arguments do not supply them.

`SDKProfile` requires an environment ID, named partition and profile revision.
Use a new environment ID for an independently restored SDK database: conversation
and execution IDs may repeat across copies. A changed callback, provider mapping,
tool implementation, target contract or policy routing requires a new profile
revision and partition. Pending work keeps its original binding.

`ToolBinding` supplies the exact tool implementation SHA-256, argument schema,
target, target environment, expected revision, policy revision, principals and
selected provider. `tool_dispatch_schema()` constructs the registered closed
object schema. Local references in a nested argument schema are rebased when the
schema is embedded. Reviewers see all four payload fields:

* The registered tool name.
* The exact implementation digest.
* Foreground or background execution mode.
* The validated argument values that the handler receives.

The action also retains the owner, requester, evidence, target and full SDK
causality. The stable local action identity hashes the tuple
`(environment_id, owner_id, execution_key, authorization_request_id)`.
Changing any bound content under that identity conflicts rather than replacing
the action. Argument objects are detached before journaling and again at actual
handler entry.

The following is the integration shape; the runnable examples below contain all
provisioning, schema registration, review and shutdown code:

```python
bridge = ContinuumBridge(service, profile, [binding])
guarded_tool = bridge.guard_tool(original_tool_spec)

sdk = AgentSDK(
    sdk_config,
    partition=profile.partition,
    profile_revision=profile.profile_revision,
    tools=[guarded_tool],
    tool_hooks=bridge.hooks(existing_application_hooks),
    # Host-provided model, infrastructure and other configuration.
)
```

The wrapper preserves execution mode, context, timeout and completion semantics.
It gives `ToolSpec.version` a digest that includes the host binding; the SDK then
refuses a changed binding in an existing registered partition. This does not
remove the host's obligation to version other callback semantics explicitly.
Built-in `run_command` / `execute_skill` callbacks can use `guard_callback()`;
the host must explicitly advance their SDK profile revision when their routing
changes. An adapter-backed `ToolSpec` is deliberately refused by `guard_tool()`:
place `OperationGuard` inside that adapter's existing host operation core and
preserve the SDK's accepted-operation lifecycle.

## Hook, review and resolution

`before_tool` performs local validation and a durable transaction. An action,
SDK link and selected provider's delivery intent commit together. It returns
`ToolDecision.defer` without waiting for a human or calling an approval provider.
The SDK's default five-second hook bound remains in force and failures block the
call. Evidence pin acquisition and external provider requests are worker work.
Explicitly allowed local policy can return allow; a direct disposition prevents
a spurious SDK resolution job.

`bridge.hooks(existing)` preserves existing observer callbacks, combines the
existing decision gate with the review bridge, and preserves completion
authorization with an AND condition. A deny wins. Independent simultaneous human
review authorities cannot share one SDK deferral and are refused explicitly;
combine their requirements in a single durable policy first.

After a reviewer commits a terminal decision, the service writes a resolution
intent in the same transaction. The worker leases it with a fence and selects an
owner scope from the exact immutable route:

```python
router = SDKRouter()
router.register(profile.environment_id, sdk)
resolver = ResolutionWorker(
    service,
    router.scope,
    worker_id="authorization-worker:1",
    wakeup=enqueue_host_scheduler_hint,
)
await resolver.run_once()
```

The optional wakeup function durably signals a host scheduler; it must not be
an unbounded model turn. The scheduler periodically uses `list_runnable`, then
resumes only the exact linked conversation and run. `SDKRouter.resume_runnable`
shows this public-API pickup. Periodic pickup covers lost notification hints.

The worker handles these races:

| Situation | Durable result |
| --- | --- |
| Decision arrives before SDK deferral commit | `UnknownAuthorization` retains a pending resolution intent while the same run can still defer |
| SDK applied the decision but acknowledgement was lost | The same decision is replayed; the SDK's duplicate receipt completes the intent |
| Opposite SDK decision exists | Visible conflict, never overwritten |
| SDK run was cancelled | `late_ignored`, no wakeup or resurrection |
| Hook committed locally and then failed | Public SDK authorization-failed events classify the exact link as orphan |
| SDK run was replaced, removed or completed without a matching deferral | Visible orphan; never reassigned to another execution |
| Original route is unavailable | Pending technical retry with bounded delay; no alternate profile or provider |

Event inspection for orphan classification is bounded. If exact failure evidence
is no longer available, the worker leaves an explicit conflict for an operator
instead of inventing permission or a missing event history. A nonexpiring human
review never holds a SQL transaction, SDK worker, scheduler lease or HTTP request.

## Actual dispatch and effects

The final guard is mandatory because Continuum can use a stored allow without
calling `before_tool` again. At actual handler dispatch the bridge verifies the
owner, profile, partition, SDK IDs, tool implementation and exact canonical
arguments. It then:

1. Claims the action for one deterministic execution ID.
2. For an external provider, fetches current authenticated state and prepares the
   same stable consumption attempt, even if consumption was previously recorded.
3. Rechecks current grants, independent holds, evidence, target revision and the
   execution-start deadline.
4. Commits a one-attempt start intent with an atomic fence.
5. Calls the original trusted handler and records a definitive result, or an
   uncertain result if an exception or lost acknowledgement obscures the outcome.

Local human review defaults to no deadline. AAP must be explicitly selected with
a finite deadline and a configured `prepare_provider` callback; an unconfigured
external guard blocks. AAP expiration never becomes local approval. A new review
requires a new action rather than a changed binding on an old SDK deferral.

The host still performs its own current permission check and target CAS
atomically at the resource boundary. `FencedEffectExecutor` defines this contract
for Harness, whose supplied references are plans rather than an implemented host.
`OperationGuard` is the shared non-agent/agent operation entry point. Its
`FakeHarnessExecutor(test_mode=True)` counts effects, fences duplicate attempts,
checks target revisions, and injects crashes before or after an effect for tests.
The fake is never selected as a production or outage fallback.

An out-of-process SDK worker uses `adapters.remote.RemoteAuthorizationClient`
with one requester transport and one executor transport. Submit retries stay on
the original requester credential; claim, `/dispatch` and execution reports use
the executor. The trusted host adapter alone calls `/dispatch` and hands the
typed `DispatchStartReceipt.dispatch_fence` to the real effect boundary. The
client performs no mutating retries and refuses another owner/route. Wrong-role
or cross-owner use fails closed at the server.

During a wrapped handler, `current_dispatch_authorization()` exposes a detached
exact action, claim execution ID, dispatch fence and trusted executor identity.
It is scoped to that invocation and propagated to synchronous worker threads.
It is unavailable outside the guard. A handler can forward these bindings to its
existing host operation core without adding invented fields to SDK ToolContext
or ExecutionIdentity. The fence remains an operation identity; it does not
replace transport authentication or resource permissions.

A repeated started attempt is a reconciliation problem. It cannot start again,
including after a worker restart, cancellation, provider-consume retry or lost
execution-report acknowledgement. A known host pre-effect refusal after a start
intent is recorded as a definitive failed attempt; an exception is uncertain.
`OperationGuard.inspect()` reads host evidence without execution. An authorized
operator can record a verified retained receipt with
`service.reconcile_execution(..., proof=...)`; that operation does not create
another execution attempt or promise rollback.

## Real accepted jobs and completion

Returning `ToolPending` means a real host accepted durable work. It is never an
authorization-wait marker. The wrapper retains the accepted external job ID and
executor reference before returning that value, while the SDK owns waiting,
background scheduling, deadlines and eventual transcript insertion.

Completion is disabled unless a trusted `completion_authorizer` is configured.
That callback must consult authenticated transport context. A `completed_by`
string or job ID alone is not identity proof. The bridge additionally checks the
stored owner, environment, partition, profile, conversation, run, execution,
external job and executor reference. Any existing application completion callback
must also allow the request.

`complete_pending(router, principal, ...)` uses the same `SDKRouter` to select the
original owner/environment/partition/profile; it does not accept an arbitrary
conversation scope that could belong to another restored database. It reconciles
a definitive real-job result through public
`submit_tool_result` and then the authorization receipt API. Supply the same
durable `ExecutionReceipt`, including its original timestamp, on every retry.
The SDK deduplicates an identical tool result; authorization deduplicates the
same receipt. Different result content conflicts. An authorization-report outage
can be repaired by replaying the exact completion without re-running the effect.

## Runnable demonstrations and verification

After installing this project with its test dependencies and the exact pinned SDK:

```bash
python examples/continuum_review_demo.py
python examples/continuum_revocation_demo.py
python examples/continuum_pending_demo.py
python examples/harness_guard_demo.py
pytest tests/test_continuum_adapter.py tests/test_harness_guard.py -q
```

The review demonstration closes and reopens both workers, then produces one
guarded effect and one tool result. The revocation variant produces zero effects
after stored SDK allow. The pending demonstration covers foreground and background
accepted jobs and shows accepted/duplicate completion receipts. The Harness demo
needs only core test dependencies and shows a lost effect acknowledgement,
retained `uncertain` state, and read-only reconciliation of the original receipt.

The integration tests use the real pinned SDK with a scripted model and separate
disposable authorization and SDK databases. They exercise a 366-day clock advance,
restart, early decisions, receipt loss, cancellation, orphan/conflict resolution,
revocation, changed arguments and implementation profiles, sequential tool batches,
foreground/background jobs, completion authentication and host effect races.
They never import reference test helpers, query SDK private tables, contact an
inference service or execute production operations.
