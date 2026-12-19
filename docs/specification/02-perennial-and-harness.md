# Perennial and Harness integration implementation

## Actual SDK surface (pinned source included)

Perennial commit in references/PROVENANCE.json is f680da40857fb7a95deaed5aeab01a1d10a1f5dd.
Use public imports; private source is included to explain guarantees, not to justify private-table
coupling. AgentSDK constructor accepts tool_hooks, lifecycle_hooks, generation_hooks, partition,
profile_revision, model/tools/skills and operator_only. Actual tool policy uses:

```
ToolHooks(before_tool=callback, after_tool=observer, on_tool_error=observer,
          authorize_completion=callback, timeout_seconds=5.0)
```

before_tool receives ToolRequest: conversation_id, run_id, tool_call_id, tool_name, validated
arguments, execution_key, execution_mode, message_id, attempt, correlation_id, identity,
authorization_request_id, metadata, owner_id. Identity comes from host state. Arguments are detached
copies but remain untrusted proposed action data. ToolDecision is allow/deny/defer. Hook errors and
timeouts fail closed. after_tool/on_tool_error observers cannot undo committed effects and can be lost.

`scope.resolve_authorization(conversation_id, authorization_request_id, decision="allow"|"deny",
decided_by=..., reason=...)` returns AuthorizationReceipt with applied/duplicate/late_ignored.
UnknownAuthorization means no matching row; AuthorizationConflict means opposite prior resolution.
Resolve under correct authenticated owner scope or trusted SystemScope. Agent code never chooses
SystemScope credentials. Resolving makes work runnable; external host scheduler must resume it.

read_all_events is public on SystemScope; global bridge needs explicit ALL_PARTITIONS privilege.
Tool/approval lifecycle events are metadata; fetch action arguments from authorized adapter journal
or capture service, not from event log. Use copied tests/test_tool_hooks.py and orchestration examples.

## Durable hook bridge

1. Receive request; resolve trusted purpose/tool implementation/destination/policy from host registry.
2. Validate arguments against registered action schema; run deterministic local permission policy.
3. For explicit local allowed actions, return allow. For denied, return deny with bounded reason.
4. For review, calculate stable owner/environment/execution mapping. Atomically persist action and
   approval-delivery intent in authorization DB with canonical digest and original SDK linkage.
5. Return defer immediately after local commit. Do NOT await human or long remote API call.
6. Worker delivers request to selected provider idempotently; poll/notify decisions into local DB.
7. Resolution worker checks SDK pending row, verifies decision and records resolution intent, calls
   public resolve_authorization, saves receipt, wakes correct host scheduler. Periodic reconciliation
   covers crashes between these steps. No SDK SQL transaction extends into remote service call.

Early-decision race: step 6 may finish before SDK commits defer. Keep intent and retry on
UnknownAuthorization while SDK run is in a state where deferral may still arrive. Bound technical
retry intervals but not human waiting. Inspect run/pending state to classify orphaned local actions;
do not poll unknown forever if SDK never deferred. Hook may commit locally then timeout before SDK
accepts the decision: local request is orphaned and cannot authorize unrelated new execution.

Resolution crash: applied remotely but receipt lost -> repeat same decision, accept SDK duplicate.
Opposite outcome is conflict requiring audit, never overwrite. Late cancelled request -> late_ignored;
do not resume cancelled work. Several deferred tools in a batch retain separate execution/action IDs.

## Dispatch-time guard (mandatory)

SDK can persist an allow resolution and resume later without calling before_tool again. Therefore
the executor MUST also verify current grants, action binding, target, claims and execution-start
validity just before effect. Put this in a trusted Harness gateway/effects adapter or a ToolSpec
handler/execution adapter wrapper. The wrapper guards the existing effect; SDK still owns invocation,
journaling, ToolPending, cancellation, completion and result delivery. Never execute the tool inside
the hook or inside an AAP Gate wrapper that competes with SDK lifecycle.

Local provider: dispatch guard checks approved action and claims its execution. AAP: authenticated
latest request must match, approval still valid, and official consume endpoint must succeed with
stable attempt key before effect starts. Record consume intent and returned consumption; execute
only if this adapter knows it owns the same attempt. Recheck expiry immediately before actual start.
One request cannot authorize another tool execution even with identical arguments.

If a wrapper cannot obtain a claim because of an unavailable service, use an explicit pre-effect
blocked/rejected result supported by the adapter. Never pretend a remote executor accepted work
with ToolPending unless real durable work was accepted. If service may already have launched work,
report uncertain and reconcile via SDK recovery semantics. Guard placement must be tested for
foreground, background, pending remote tools and tool-batch behavior.

approve -> resolution allow -> long SDK suspension -> grant revoked/approval expired is a required
negative test: no effect runs. A new human review uses a new action/request and explicit host flow;
do not silently mutate the old SDK deferral or map an expired AAP approval to unbounded local allow.

## Multiple hooks and recovery profiles

Only one before_tool callback is configured; compose local policy + approval bridge deliberately.
Deny is terminal; review waits; allow requires all configured gates. Do not replace existing
application hooks silently. before_run/before_resume can enforce purpose budgets/current state but
do not replace per-effect guards. GenerationHooks.before_generation can enforce inference budgets;
GenerationRequest has no role/ExecutionIdentity field, so trusted lookup uses environment/run links.

New hook routing/semantics require new profile_revision and SDK partition. Register same callbacks
in all recovery workers for that binding. A recovering worker cannot use a different AAP instance,
policy mapping or target credential silently. Credentials rotate by trusted configuration without
changing source action identity; maintain approval provider linkage for pending requests.

## Harness integration

Harness plan 08 already says no external MCP gateway; keep it. Agent tools and platform operations
both invoke same authenticated operation core; grants checked at gateway and execution. Non-agent
REST/CLI promotion still needs authorization at operation boundary. SDK hook alone covers only
SDK tool traffic, not all effect paths. Harness deny-only prehooks should not become a second
human wait mechanism; represent approval-required operations as durable review/effect intents.

Use current actor, project/module scope, binding revision, tool catalog schema hash, executor
identity and destination grants from Harness. Candidate patches to MCP/tools do not modify the
trusted host guard. Broad shell tools cannot enforce individual downstream commands by tool name
alone: execute them with restricted OS/network credentials appropriate to the approved scope.

Observer promotion request references candidate manifest and report artifacts, target revision and
approved migration/rollback plan. Harness executes only an exact digest-pinned release/change request
after existing branch/review/promotion rules ALSO pass. Authorization approval does not bypass
Oracle evidence rules, Forgejo branch protection or service compatibility gates.

## Required integration example deliverables

Provide (a) complete local review tool deferral/resolution demo with fake model and temporary SDK
store, (b) guarded tool adapter demo showing revocation after SDK resolution, (c) observer promotion
fake client using shared golden action, (d) optional AAP finite-window consume demo, (e) background
tool/remote completion case with authorize_completion intact. Never use production credentials.
